/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "x509_cert_chain_validator_openssl_private.h"
#include "x509_cert_chain_validator_openssl_crl.h"
#include "x509_cert_chain_validator_openssl_verify.h"
#include "x509_cert_chain_validator_openssl_ocsp.h"

static bool IsValidHttpUrl(const char *url)
{
    if (url == NULL) {
        return false;
    }
    // Only allow http:// or https://
    if (strncmp(url, "http://", strlen("http://")) == 0 || strncmp(url, "https://", strlen("https://")) == 0) {
        return true;
    }
    return false;
}

static X509_CRL *TryDownloadCrlFromDistPoint(DIST_POINT *dp, int *remainingCount, CfResult *ret)
{
    if (dp == NULL || dp->distpoint == NULL || dp->distpoint->type != 0) {
        return NULL;
    }

    STACK_OF(GENERAL_NAME) *names = dp->distpoint->name.fullname;
    if (names == NULL) {
        return NULL;
    }

    int nameCount = sk_GENERAL_NAME_num(names);
    for (int j = 0; j < nameCount && *remainingCount > 0; j++) {
        GENERAL_NAME *genName = sk_GENERAL_NAME_value(names, j);
        if (genName == NULL || genName->type != GEN_URI) {
            continue;
        }

        ASN1_IA5STRING *uri = genName->d.uniformResourceIdentifier;
        if (uri == NULL || uri->data == NULL) {
            continue;
        }

        char *url = (char *)uri->data;
        if (!IsValidHttpUrl(url)) {
            LOGW("Invalid CRL URL (not http/https): %{public}s", url);
            continue;
        }
        (*remainingCount)--;
        ERR_clear_error();
        X509_CRL *crl = X509_CRL_load_http(url, NULL, NULL, CRL_DOWNLOAD_TIMEOUT_SECONDS);
        if (crl != NULL) {
            LOGI("CRL download successful, URL: %{public}s", url);
            return crl;
        }
        LOGW("Failed to download the CRL, URL: %{public}s, errno: %{public}d", url, errno);
        unsigned long err = ERR_peek_error();
        int reason = ERR_GET_REASON(err);
        if (reason == BIO_R_CONNECT_TIMEOUT || reason == BIO_R_TRANSFER_TIMEOUT) {
            *ret = CF_ERR_NETWORK_TIMEOUT;
        }
    }
    return NULL;
}

static CfResult DownloadCrlFromCdp(X509 *cert, X509_CRL **crlOut, CertVerifyResultInner *result)
{
    STACK_OF(DIST_POINT) *crldp = X509_get_ext_d2i(cert, NID_crl_distribution_points, NULL, NULL);
    if (crldp == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRL_NOT_FOUND, "No CRL distribution points extension found.", result);
    }

    X509_CRL *crl = NULL;
    CfResult ret = CF_ERR_CRL_NOT_FOUND;
    int remainingCount = MAX_TOTAL_DOWNLOAD_COUNT;
    int num = sk_DIST_POINT_num(crldp);
    for (int i = 0; i < num && crl == NULL && remainingCount > 0; i++) {
        DIST_POINT *dp = sk_DIST_POINT_value(crldp, i);
        crl = TryDownloadCrlFromDistPoint(dp, &remainingCount, &ret);
    }
    sk_DIST_POINT_pop_free(crldp, DIST_POINT_free);
    if (crl != NULL) {
        *crlOut = crl;
        return CF_SUCCESS;
    }

    if (ret == CF_ERR_NETWORK_TIMEOUT) {
        RETURN_VERIFY_ERROR(CF_ERR_NETWORK_TIMEOUT, "Failed to download CRL from CDP, network timeout.", result);
    }
    RETURN_VERIFY_ERROR(CF_ERR_CRL_NOT_FOUND, "Failed to download CRL from CDP.", result);
}

static CfResult AddCrlsToStore(X509_STORE *store, const HcfX509CertRevokedParams *revokedParams,
    CertVerifyResultInner *result)
{
    for (uint32_t i = 0; i < revokedParams->crls.count; i++) {
        HcfX509Crl *x509Crl = revokedParams->crls.data[i];
        if (x509Crl == NULL) {
            continue;
        }
        X509_CRL *crl = GetX509CrlFromHcfX509Crl(x509Crl);
        if (crl == NULL) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "Failed to parse CRL.", result);
        }
        if (X509_STORE_add_crl(store, crl) != 1) {
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to add CRL to store.", result);
        }
    }
    return CF_SUCCESS;
}

static CfResult AddCertChainToStore(X509_STORE *store, STACK_OF(X509) *certChain,
    CertVerifyResultInner *result)
{
    int chainLen = sk_X509_num(certChain);
    for (int i = 0; i < chainLen; i++) {
        X509 *chainCert = sk_X509_value(certChain, i);
        if (chainCert == NULL) {
            continue;
        }
        if (X509_STORE_add_cert(store, chainCert) != 1) {
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to add cert to store.", result);
        }
    }
    return CF_SUCCESS;
}

static CfResult ProcessIgnoreError(X509 *cert, HcfX509CertValidatorOpenSSLParams *opensslParams, CfResult res)
{
    char subjectNameBuf[MAX_SUBJECT_NAME_LEN] = {0};
    char *subjectName = GetCertSubjectName(cert, subjectNameBuf, MAX_SUBJECT_NAME_LEN);
    subjectName = subjectName == NULL ? "cert not have subject name" : subjectName;
    if (opensslParams->ignoreNetworkTimeout && res == CF_ERR_NETWORK_TIMEOUT) {
        LOGW("Ignore network timeout error when check cert revocation online, cert: %{public}s",
            subjectName);
        return CF_SUCCESS;
    }
    if (opensslParams->ignoreOcspRespNotFound && res == CF_ERR_OCSP_RESPONSE_NOT_FOUND) {
        LOGW("Ignore OCSP response not found error when check cert revocation, cert: %{public}s",
            subjectName);
        return CF_SUCCESS;
    }
    if (opensslParams->ignoreCrlNotFound && res == CF_ERR_CRL_NOT_FOUND) {
        LOGW("Ignore Crl not found error when check cert revocation, cert: %{public}s", subjectName);
        return CF_SUCCESS;
    }
    return res;
}

static CfResult MapCrlErrorToResult(int err, X509 *cert, CertVerifyResultInner *result)
{
    result->errCode = err;
    switch (err) {
        case X509_V_ERR_UNABLE_TO_GET_CRL:
            RETURN_VERIFY_ERROR(CF_ERR_CRL_NOT_FOUND, "Unable to get CRL.", result);
        case X509_V_ERR_CRL_HAS_EXPIRED:
            RETURN_VERIFY_ERROR(CF_ERR_CRL_HAS_EXPIRED, "CRL has expired.", result);
        case X509_V_ERR_CRL_NOT_YET_VALID:
            RETURN_VERIFY_ERROR(CF_ERR_CRL_NOT_YET_VALID, "CRL not yet valid.", result);
        case X509_V_ERR_CRL_SIGNATURE_FAILURE:
            RETURN_VERIFY_ERROR(CF_ERR_CRL_SIGNATURE_FAILURE, "CRL signature verification failed.", result);
        case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER:
            RETURN_VERIFY_ERROR(CF_ERR_UNABLE_TO_GET_CRL_ISSUER, "Unable to get CRL issuer certificate.", result);
        case X509_V_ERR_CERT_REVOKED:
            RETURN_VERIFY_ERROR(CF_ERR_CERT_REVOKED, "Certificate is revoked by CRL.", result);
        default:
            result->errorMsg = X509_verify_cert_error_string(err);
            return ConvertOpensslErrorMsgEx(err);
    }
}

static CfResult VerifyCertByCrl(X509 *cert, X509_STORE_CTX *ctx, const HcfX509CertValidatorParams *params,
    const HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result)
{
    if (X509_STORE_CTX_init(ctx, opensslParams->store, cert, NULL) != 1) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to init X509_STORE_CTX.", result);
    }

    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_PARTIAL_CHAIN);

    CfResult ret = SetAppdata(ctx, opensslParams, params, result);
    if (ret != CF_SUCCESS) {
        return ret;
    }

    X509_STORE_CTX_set_verify_cb(ctx, VerifyCallback);

    if (params->validateDate == false) {
        X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_NO_CHECK_TIME);
    } else if (params->date != NULL) {
        X509_STORE_CTX_set_time(ctx, 0, opensslParams->date);
    }

    if (X509_verify_cert(ctx) == 1) {
        return CF_SUCCESS;
    }
    int err = X509_STORE_CTX_get_error(ctx);
    if (err == X509_V_ERR_CERT_REVOKED) {
        result->usedMethod = CERT_REVOKED_METHOD_CRL;
        result->revokedCert = cert;
        FillCrlRevocationInfo(cert, opensslParams, result);
    }
    return MapCrlErrorToResult(err, cert, result);
}

static CfResult HandleCrlNotFound(X509 *cert, X509_STORE_CTX *ctx,
    const HcfX509CertValidatorParams *params,
    const HcfX509CertValidatorOpenSSLParams *opensslParams,
    CertVerifyResultInner *result)
{
    char cacheId[MAX_REVOCATION_CACHE_ID_LEN] = {0};
    if (opensslParams->cacheEnabled &&
        BuildRevocationCacheIdentifier(cert, opensslParams->issuer, REVOCATION_TYPE_CRL,
            cacheId, sizeof(cacheId)) == CF_SUCCESS) {
        CfBlob der = {0};
        if (RevocationCacheQuery(cacheId, REVOCATION_TYPE_CRL, &der) == CF_SUCCESS && der.data != NULL) {
            const unsigned char *p = der.data;
            X509_CRL *cachedCrl = d2i_X509_CRL(NULL, &p, (long)der.size);
            if (cachedCrl != NULL && X509_STORE_add_crl(opensslParams->store, cachedCrl) == 1) {
                X509_CRL_free(cachedCrl);
                CfFree(der.data);
                X509_STORE_CTX_cleanup(ctx);
                return VerifyCertByCrl(cert, ctx, params, opensslParams, result);
            }
            if (cachedCrl != NULL) {
                X509_CRL_free(cachedCrl);
            }
        }
        CfFree(der.data);
    }

    X509_CRL *downloadedCrl = NULL;
    CfResult ret = DownloadCrlFromCdp(cert, &downloadedCrl, result);
    if (ret != CF_SUCCESS) {
        return ret;
    }

    if (X509_STORE_add_crl(opensslParams->store, downloadedCrl) != 1) {
        X509_CRL_free(downloadedCrl);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to add downloaded CRL to store.", result);
    }

    X509_STORE_CTX_cleanup(ctx);
    ret = VerifyCertByCrl(cert, ctx, params, opensslParams, result);
    /* Cache write: only cache when verification passes or revocation is explicitly determined */
    if (opensslParams->cacheEnabled && cacheId[0] != '\0' &&
        (ret == CF_SUCCESS || ret == CF_ERR_CERT_REVOKED)) {
        unsigned char *der = NULL;
        int derLen = i2d_X509_CRL(downloadedCrl, &der);
        if (derLen > 0 && der != NULL) {
            CfBlob blob = { (uint32_t)derLen, der };
            CfResult storeRet = RevocationCacheStore(cacheId, REVOCATION_TYPE_CRL, &blob,
                GetCrlExpirationTime(downloadedCrl));
            if (storeRet != CF_SUCCESS) {
                LOGW("Call RevocationCacheStore failed, ret = %{public}d.", storeRet);
            }
            OPENSSL_free(der);
        }
    }
    X509_CRL_free(downloadedCrl);
    return ret;
}

static CfResult CheckSingleCertByCrl(X509 *cert, const HcfX509CertValidatorParams *params,
    const HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result)
{
    if (opensslParams->issuer == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_UNABLE_TO_GET_CRL_ISSUER,
            "Failed to find crl issuer. Note: If partial certificate chain verification is enabled, CRL checking for" \
            "the revocation status of all certificates is not supported.",
            result);
    }

    HcfX509CertRevokedParams *revo = params->revokedParams;
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    if (ctx == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to create X509_STORE_CTX.", result);
    }

    CfResult ret = VerifyCertByCrl(cert, ctx, params, opensslParams, result);
    if (ret == CF_SUCCESS) {
        X509_STORE_CTX_free(ctx);
        return ret;
    }

    int err = X509_STORE_CTX_get_error(ctx);
    if (err == X509_V_ERR_UNABLE_TO_GET_CRL && revo->allowDownloadCrl) {
        ret = HandleCrlNotFound(cert, ctx, params, opensslParams, result);
        X509_STORE_CTX_free(ctx);
        return ret;
    } else {
        X509_STORE_CTX_free(ctx);
        return ret;
    }
}

static CfResult CheckSingleCertRevocation(X509 *cert,
    const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams,
    CertVerifyResultInner *result)
{
    CfResult res;

    // Case 1: Both CRL and OCSP enabled
    if (opensslParams->crlCheck && opensslParams->ocspCheck) {
        if (opensslParams->preferOcsp) {
            res = CheckSingleCertByOcsp(cert, params, opensslParams, result);
            if (res == CF_ERR_OCSP_RESPONSE_NOT_FOUND || res == CF_ERR_NETWORK_TIMEOUT) {
                res = CheckSingleCertByCrl(cert, params, opensslParams, result);
            }
        } else {
            res = CheckSingleCertByCrl(cert, params, opensslParams, result);
            if (res == CF_ERR_UNABLE_TO_GET_CRL_ISSUER || res == CF_ERR_CRL_NOT_FOUND ||
                res == CF_ERR_NETWORK_TIMEOUT) {
                res = CheckSingleCertByOcsp(cert, params, opensslParams, result);
            }
        }
        return res;
    }

    // Case 2: OCSP only
    if (opensslParams->ocspCheck) {
        return CheckSingleCertByOcsp(cert, params, opensslParams, result);
    }

    // Case 3: CRL only
    if (opensslParams->crlCheck) {
        return CheckSingleCertByCrl(cert, params, opensslParams, result);
    }

    return CF_SUCCESS;
}

static CfResult CheckCertRevocation(CertVerifyResultInner *result, const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams)
{
    if (result->certChain == NULL) {
        return CF_SUCCESS;
    }
    int chainLen = sk_X509_num(result->certChain);
    if (chainLen <= 0) {
        return CF_SUCCESS;
    }
    int checkCount = opensslParams->revocationCheckAll ? chainLen : 1;

    for (int i = 0; i < checkCount; i++) {
        X509 *cert = sk_X509_value(result->certChain, i);

        if (X509_self_signed(cert, 0) > 0) {
            continue;
        }

        // Set issuer from certChain
        opensslParams->issuer = (i + 1 < chainLen) ? sk_X509_value(result->certChain, i + 1) : NULL;

        CfResult res = CheckSingleCertRevocation(cert, params, opensslParams, result);
        res = ProcessIgnoreError(cert, opensslParams, res);
        if (res != CF_SUCCESS) {
            AppendCertSubjectToErrorMsg(cert, result);
            return res;
        }
    }

    return CF_SUCCESS;
}

CfResult PerformRevocationCheck(CertVerifyResultInner *result, const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams)
{
    HcfX509CertRevokedParams *revokedParams = params->revokedParams;

    CfResult res = AddCrlsToStore(opensslParams->store, revokedParams, result);
    if (res != CF_SUCCESS) {
        return res;
    }
    res = AddCertChainToStore(opensslParams->store, result->certChain, result);
    if (res != CF_SUCCESS) {
        return res;
    }

    return CheckCertRevocation(result, params, opensslParams);
}
