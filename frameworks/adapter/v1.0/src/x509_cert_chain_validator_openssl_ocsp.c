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
#include "x509_cert_chain_validator_openssl_ocsp.h"

static const EVP_MD *GetOcspDigestByType(int32_t digestType)
{
    switch (digestType) {
        case OCSP_DIGEST_SHA1:
            return EVP_sha1();
        case OCSP_DIGEST_SHA224:
            return EVP_sha224();
        case OCSP_DIGEST_SHA384:
            return EVP_sha384();
        case OCSP_DIGEST_SHA512:
            return EVP_sha512();
        case OCSP_DIGEST_SHA256:
        default:
            return EVP_sha256();
    }
}

static CfResult GetOcspStatusResult(int status, CertVerifyResultInner *result)
{
    switch (status) {
        case V_OCSP_CERTSTATUS_GOOD:
            return CF_SUCCESS;
        case V_OCSP_CERTSTATUS_REVOKED:
            RETURN_VERIFY_ERROR(CF_ERR_CERT_REVOKED, "Certificate is revoked by OCSP.", result);
        case V_OCSP_CERTSTATUS_UNKNOWN:
            RETURN_VERIFY_ERROR(CF_ERR_OCSP_CERT_STATUS_UNKNOWN,
                "OCSP certificate status unknown.", result);
        default:
            LOGD("OCSP certificate status: %{public}d", status);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "OCSP certificate status unknown.", result);
    }
}

static bool FindOcspResponseStatus(X509 *cert, X509 *issuer, OCSP_BASICRESP *bs,
    int *status, OcspTimeInfo *timeInfo)
{
    int respCount = OCSP_resp_count(bs);
    for (int i = 0; i < respCount; i++) {
        OCSP_SINGLERESP *singleResp = OCSP_resp_get0(bs, i);
        if (singleResp == NULL) {
            continue;
        }

        const OCSP_CERTID *respCertId = OCSP_SINGLERESP_get0_id(singleResp);
        if (respCertId == NULL) {
            continue;
        }

        ASN1_OBJECT *hashAlg = NULL;
        OCSP_id_get0_info(NULL, &hashAlg, NULL, NULL, (OCSP_CERTID *)respCertId);
        if (hashAlg == NULL) {
            continue;
        }

        const EVP_MD *respMd = EVP_get_digestbyobj(hashAlg);
        if (respMd == NULL) {
            continue;
        }

        OCSP_CERTID *certId = OCSP_cert_to_id(respMd, cert, issuer);
        if (certId == NULL) {
            continue;
        }

        if (OCSP_id_cmp(certId, respCertId) == 0) {
            int reason;
            ASN1_GENERALIZEDTIME *revtime = NULL;
            *status = OCSP_single_get0_status(singleResp, &reason, &revtime,
                &timeInfo->thisUpdate, &timeInfo->nextUpdate);
            timeInfo->reason = reason;
            timeInfo->revocationTime = revtime;
            OCSP_CERTID_free(certId);
            return *status >= 0;
        }
        OCSP_CERTID_free(certId);
    }
    return false;
}

static CfResult VerifyLocalOcspResponse(X509 *cert, X509 *issuer,
    OCSP_BASICRESP *bs,
    const HcfX509CertValidatorOpenSSLParams *opensslParams,
    CertVerifyResultInner *result)
{
    int status = V_OCSP_CERTSTATUS_UNKNOWN;
    OcspTimeInfo timeInfo = { 0 };
    if (!FindOcspResponseStatus(cert, issuer, bs, &status, &timeInfo)) {
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_NOT_FOUND, "OCSP response not found.", result);
    }

    if (OCSP_basic_verify(bs, result->certChain, opensslParams->store, 0) != 1) {
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_SIGNATURE_FAILURE,
            "OCSP signature verification failed or cert verification failed.", result);
    }

    if (status == V_OCSP_CERTSTATUS_REVOKED) {
        result->usedMethod = CERT_REVOKED_METHOD_OCSP;
        result->revokedCert = cert;
        result->revocationReason = timeInfo.reason;
        FormatRevocationTime((const ASN1_TIME *)timeInfo.revocationTime, result->revocationTime,
            sizeof(result->revocationTime));
    }

    CfResult ret = GetOcspStatusResult(status, result);
    if (ret != CF_SUCCESS) {
        return ret;
    }
    if (OCSP_check_validity(timeInfo.thisUpdate, timeInfo.nextUpdate, OCSP_RESPONSE_TIMEOUT_TIME, -1) != 1) {
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_INVALID, "OCSP response has expired.", result);
    }
    return CF_SUCCESS;
}

static CfResult VerifyOcspResponseForCert(X509 *cert, X509 *issuer,
    CfBlob *ocspResponseData,
    const HcfX509CertValidatorOpenSSLParams *opensslParams,
    CertVerifyResultInner *result)
{
    const unsigned char *p = ocspResponseData->data;
    OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE(NULL, &p, ocspResponseData->size);
    if (resp == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_INVALID, "Failed to parse OCSP response.", result);
    }

    if (OCSP_response_status(resp) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        OCSP_RESPONSE_free(resp);
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_INVALID, "OCSP response status is not successful.", result);
    }

    OCSP_BASICRESP *bs = OCSP_response_get1_basic(resp);
    OCSP_RESPONSE_free(resp);
    if (bs == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to get basic OCSP response.", result);
    }

    CfResult res = VerifyLocalOcspResponse(cert, issuer, bs, opensslParams, result);

    OCSP_BASICRESP_free(bs);
    return res;
}

void StoreOcspResponseToCache(X509 *cert, const HcfX509CertValidatorOpenSSLParams *opensslParams,
    OCSP_RESPONSE *resp, ASN1_GENERALIZEDTIME *nextUpdate)
{
    if (!opensslParams->cacheEnabled || resp == NULL) {
        return;
    }
    char cacheId[MAX_REVOCATION_CACHE_ID_LEN] = {0};
    if (BuildRevocationCacheIdentifier(cert, opensslParams->issuer, REVOCATION_TYPE_OCSP,
        cacheId, sizeof(cacheId)) != CF_SUCCESS) {
        return;
    }
    unsigned char *der = NULL;
    int derLen = i2d_OCSP_RESPONSE(resp, &der);
    if (derLen <= 0 || der == NULL) {
        return;
    }
    uint64_t expiration = Asn1TimeToTimestamp((const ASN1_TIME *)nextUpdate);
    if (expiration == 0) {
        expiration = (uint64_t)(time(NULL) + OCSP_CACHE_FALLBACK_EXPIRE_SECONDS);
    }
    CfBlob blob = { (uint32_t)derLen, der };
    CfResult storeRet = RevocationCacheStore(cacheId, REVOCATION_TYPE_OCSP, &blob, expiration);
    if (storeRet != CF_SUCCESS) {
        LOGW("Call RevocationCacheStore failed, ret = %{public}d.", storeRet);
    }
    OPENSSL_free(der);
}

static void FillOcspRevocationInfo(X509 *cert, int reason, const ASN1_GENERALIZEDTIME *revtime,
    CertVerifyResultInner *result)
{
    result->usedMethod = CERT_REVOKED_METHOD_OCSP;
    result->revokedCert = cert;
    result->revocationReason = reason;
    FormatRevocationTime((const ASN1_TIME *)revtime, result->revocationTime, sizeof(result->revocationTime));
}

static CfResult VerifyOnlineOcspResponse(OCSP_REQUEST *req, OCSP_RESPONSE *resp, OCSP_CERTID *certId, X509 *cert,
    const HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result)
{
    int status = OCSP_response_status(resp);
    if (status != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        LOGD("OCSP response status is %{public}d", status);
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_NOT_FOUND, "OCSP response status is not successful.", result);
    }

    OCSP_BASICRESP *bs = OCSP_response_get1_basic(resp);
    if (bs == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to get basic OCSP response.", result);
    }

    int nonceRet = OCSP_check_nonce(req, bs);
    if (nonceRet == 0) {
        OCSP_BASICRESP_free(bs);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "OCSP nonces both present, but not equal.", result);
    }
    if (nonceRet == -1) {
        LOGW("OCSP response nonce absent");
    }

    ASN1_GENERALIZEDTIME *thisUpdate = NULL;
    ASN1_GENERALIZEDTIME *nextUpdate = NULL;
    ASN1_GENERALIZEDTIME *revtime = NULL;
    int revocationReason = REVOCATION_REASON_NONE;

    if (OCSP_resp_find_status(bs, certId, &status, &revocationReason, &revtime, &thisUpdate, &nextUpdate) != 1) {
        OCSP_BASICRESP_free(bs);
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_NOT_FOUND,
            "Online OCSP response not found.", result);
    }

    if (OCSP_basic_verify(bs, result->certChain, opensslParams->store, 0) != 1) {
        OCSP_BASICRESP_free(bs);
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_SIGNATURE_FAILURE,
            "Online OCSP signature verification failed or cert verification failed.", result);
    }

    if (status == V_OCSP_CERTSTATUS_REVOKED) {
        FillOcspRevocationInfo(cert, revocationReason, revtime, result);
    }

    CfResult cfRet = GetOcspStatusResult(status, result);
    if (cfRet == CF_SUCCESS) {
        if (OCSP_check_validity(thisUpdate, nextUpdate, OCSP_RESPONSE_TIMEOUT_TIME, -1) != 1) {
            OCSP_BASICRESP_free(bs);
            RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_INVALID, "Online OCSP response has expired.", result);
        }
    }

    /* Only cache when the status is conclusive (GOOD/REVOKED/UNKNOWN); */
    /* do not cache when signature/validity verification fails */
    if (status == V_OCSP_CERTSTATUS_GOOD || status == V_OCSP_CERTSTATUS_REVOKED ||
        status == V_OCSP_CERTSTATUS_UNKNOWN) {
        StoreOcspResponseToCache(cert, opensslParams, resp, nextUpdate);
    }

    OCSP_BASICRESP_free(bs);
    return cfRet;
}

static CfResult CreateConnectBio(const char *host, const char *port, BIO **bio, CertVerifyResultInner *result)
{
    BIO *tmpBio = BIO_new_connect(host);
    if (tmpBio == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to create connect BIO.", result);
    }
    BIO_set_conn_port(tmpBio, port);
    int ret = BIO_do_connect_retry(tmpBio, OCSP_REQUEST_TIMEOUT_SECONDS, 0);
    if (ret == 1) {
        *bio = tmpBio;
        return CF_SUCCESS;
    }
    BIO_free(tmpBio);
    int reason = ERR_GET_REASON(ERR_peek_error());
    if (reason == BIO_R_CONNECT_TIMEOUT || reason == BIO_R_TRANSFER_TIMEOUT) {
        LOGW("OCSP tcp connect timeout, reason=%{public}d", reason);
        RETURN_VERIFY_ERROR(CF_ERR_NETWORK_TIMEOUT, "OCSP tcp connect timeout.", result);
    }
    RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_NOT_FOUND, "OCSP tcp connect failed.", result);
}

static CfResult CreateOcspRequest(X509 *cert, X509 *issuer,
    const HcfX509CertRevokedParams *revo, CertVerifyResultInner *result, OCSP_REQUEST **reqOut)
{
    const EVP_MD *md = GetOcspDigestByType(revo->ocspDigest);
    *reqOut = OCSP_REQUEST_new();
    if (*reqOut == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to create OCSP request.", result);
    }

    OCSP_CERTID *certId = OCSP_cert_to_id(md, cert, issuer);
    if (certId == NULL) {
        OCSP_REQUEST_free(*reqOut);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to create OCSP cert ID.", result);
    }

    if (OCSP_request_add0_id(*reqOut, certId) == NULL) {
        OCSP_REQUEST_free(*reqOut);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to add cert ID to OCSP request.", result);
    }

    if (OCSP_request_add1_nonce(*reqOut, NULL, -1) != 1) {
        OCSP_REQUEST_free(*reqOut);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to add nonce to OCSP request.", result);
    }
    return CF_SUCCESS;
}

static inline void FreeOcspConnectInfo(OcspConnectInfo *info)
{
    if (info == NULL) {
        return;
    }
    OPENSSL_free(info->host);
    OPENSSL_free(info->port);
    OPENSSL_free(info->path);
}

static CfResult SetupOcspRequestContext(BIO *bio, const OcspConnectInfo *info,
    OCSP_REQUEST *req, OSSL_HTTP_REQ_CTX **ctx, CertVerifyResultInner *result)
{
    OSSL_HTTP_REQ_CTX *ctxTmp = OCSP_sendreq_new(bio, info->path, NULL, -1);
    if (ctxTmp == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to create OCSP request context.", result);
    }

    if (OCSP_REQ_CTX_add1_header(ctxTmp, "Accept", "application/ocsp-response") != 1) {
        OSSL_HTTP_REQ_CTX_free(ctxTmp);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to set OCSP request accept.", result);
    }

    if (OCSP_REQ_CTX_add1_header(ctxTmp, "Host", info->host) != 1) {
        OSSL_HTTP_REQ_CTX_free(ctxTmp);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to set OCSP request host.", result);
    }

    if (OCSP_REQ_CTX_set1_req(ctxTmp, req) != 1) {
        OSSL_HTTP_REQ_CTX_free(ctxTmp);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to set OCSP request.", result);
    }
    *ctx = ctxTmp;
    return CF_SUCCESS;
}

static CfResult SendOcspRequestWithTimeout(BIO *bio, const OcspConnectInfo *info, OCSP_REQUEST *req,
    OCSP_RESPONSE **respOut, CertVerifyResultInner *result)
{
    OSSL_HTTP_REQ_CTX *ctx = NULL;
    CfResult res = SetupOcspRequestContext(bio, info, req, &ctx, result);
    if (res != CF_SUCCESS) {
        return res;
    }

    OCSP_RESPONSE *resp = NULL;
    int ret;
    int tryNum = TRY_CONNECT_TIMES;
    time_t startTime = time(NULL);
    struct timespec waitTime;
    waitTime.tv_sec = 0;
    waitTime.tv_nsec = MAX_WAIT_TIME_NANOSECONDS;
    while (tryNum > 0) {
        ret = OCSP_sendreq_nbio(&resp, ctx);
        if (ret != -1) {
            break;
        }
        ret = BIO_wait(bio, time(NULL) + 1, 0);
        LOGW("BIO_wait ret=%{public}d, errno=%{public}d", ret, errno);
        if (ret <= 0 && (time(NULL) - startTime) < OCSP_REQUEST_TIMEOUT_SECONDS) {
            nanosleep(&waitTime, NULL);
            continue;
        }
        tryNum--;
    }
    OSSL_HTTP_REQ_CTX_free(ctx);

    if (resp != NULL) {
        *respOut = resp;
        LOGI("OCSP response download successful, URL: %{public}s", info->url);
        return CF_SUCCESS;
    }

    LOGW("OCSP response download failed, URL: %{public}s, errno: %{public}d", info->url, errno);
    int reason = ERR_GET_REASON(ERR_peek_error());
    if (reason == BIO_R_CONNECT_TIMEOUT || reason == BIO_R_TRANSFER_TIMEOUT) {
        LOGW("OCSP request timeout, reason=%{public}d", reason);
        RETURN_VERIFY_ERROR(CF_ERR_NETWORK_TIMEOUT, "OCSP request timeout.", result);
    }
    RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_NOT_FOUND, "OCSP response download failed.", result);
}

static CfResult TrySingleOcspUrl(const char *url, OcspCheckContext *ctx,
    const HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result)
{
    OcspConnectInfo info = {0};

    if (OCSP_parse_url(url, &info.host, &info.port, &info.path, &info.useSsl) != 1) {
        LOGW("Failed to parse OCSP URL: %{public}s", url);
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_NOT_FOUND, "Failed to parse OCSP URL.", result);
    }
    info.url = url;

    (*ctx->remainingCount)--;
    BIO *bio = NULL;
    CfResult ret = CreateConnectBio(info.host, info.port, &bio, result);
    if (ret != CF_SUCCESS) {
        FreeOcspConnectInfo(&info);
        return ret;
    }

    OCSP_RESPONSE *resp = NULL;
    ret = SendOcspRequestWithTimeout(bio, &info, ctx->req, &resp, result);
    BIO_free(bio);
    FreeOcspConnectInfo(&info);
    if (ret != CF_SUCCESS) {
        return ret;
    }

    ret = VerifyOnlineOcspResponse(ctx->req, resp, ctx->certId, ctx->cert, opensslParams, result);
    OCSP_RESPONSE_free(resp);
    return ret;
}

static CfResult PerformOnlineOcspCheck(X509 *cert, X509 *issuer,
    const HcfX509CertValidatorParams *params,
    const HcfX509CertValidatorOpenSSLParams *opensslParams,
    CertVerifyResultInner *result)
{
    STACK_OF(OPENSSL_STRING) *ocspUrls = X509_get1_ocsp(cert);
    if (ocspUrls == NULL || sk_OPENSSL_STRING_num(ocspUrls) == 0) {
        X509_email_free(ocspUrls);
        RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_NOT_FOUND, "No OCSP URL found in certificate.", result);
    }

    OCSP_REQUEST *req = NULL;
    CfResult res = CreateOcspRequest(cert, issuer, params->revokedParams, result, &req);
    if (res != CF_SUCCESS) {
        X509_email_free(ocspUrls);
        return res;
    }

    OCSP_ONEREQ *oneReq = OCSP_request_onereq_get0(req, 0);
    if (oneReq == NULL) {
        OCSP_REQUEST_free(req);
        X509_email_free(ocspUrls);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to get OCSP onereq.", result);
    }

    OCSP_CERTID *certId = OCSP_CERTID_dup(OCSP_onereq_get0_id(oneReq));
    if (certId == NULL) {
        OCSP_REQUEST_free(req);
        X509_email_free(ocspUrls);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to duplicate OCSP cert ID.", result);
    }

    int remainingCount = MAX_TOTAL_DOWNLOAD_COUNT;
    OcspCheckContext ctx = { req, certId, cert, &remainingCount };
    res = CF_ERR_OCSP_RESPONSE_NOT_FOUND;
    for (int i = 0; i < sk_OPENSSL_STRING_num(ocspUrls) && remainingCount > 0; i++) {
        res = TrySingleOcspUrl(sk_OPENSSL_STRING_value(ocspUrls, i), &ctx, opensslParams, result);
        if (res != CF_ERR_OCSP_RESPONSE_NOT_FOUND && res != CF_ERR_NETWORK_TIMEOUT) {
            break;
        }
    }
    OCSP_CERTID_free(certId);
    OCSP_REQUEST_free(req);
    X509_email_free(ocspUrls);
    return res;
}

CfResult GetIssuerFromStore(X509 *cert, X509_STORE *store,
    X509 **issuer, CertVerifyResultInner *result)
{
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    if (ctx == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to create X509_STORE_CTX when checking OCSP.", result);
    }

    if (X509_STORE_CTX_init(ctx, store, cert, NULL) != 1) {
        X509_STORE_CTX_free(ctx);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to init X509_STORE_CTX when checking OCSP.", result);
    }

    // Get issuer from store
    int ret = X509_STORE_CTX_get1_issuer(issuer, ctx, cert);
    X509_STORE_CTX_free(ctx);
    if (ret == 1) {
        return CF_SUCCESS;
    }

    if (ret == 0) {
        RETURN_VERIFY_ERROR(CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
            "No issuer found from store when checking OCSP.", result);
    }

    RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to get issuer from store when checking OCSP.", result);
}

static CfResult TryOcspCache(X509 *cert, X509 *issuer,
    const HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result)
{
    char cacheId[MAX_REVOCATION_CACHE_ID_LEN] = {0};
    if (BuildRevocationCacheIdentifier(cert, issuer, REVOCATION_TYPE_OCSP,
        cacheId, sizeof(cacheId)) != CF_SUCCESS) {
        return CF_ERR_OCSP_RESPONSE_NOT_FOUND;
    }
    CfBlob der = {0};
    if (RevocationCacheQuery(cacheId, REVOCATION_TYPE_OCSP, &der) != CF_SUCCESS || der.data == NULL) {
        CfFree(der.data);
        return CF_ERR_OCSP_RESPONSE_NOT_FOUND;
    }
    CfResult cachedRet = VerifyOcspResponseForCert(cert, issuer, &der, opensslParams, result);
    CfFree(der.data);
    return (cachedRet == CF_SUCCESS || cachedRet == CF_ERR_CERT_REVOKED ||
        cachedRet == CF_ERR_OCSP_CERT_STATUS_UNKNOWN) ? cachedRet : CF_ERR_OCSP_RESPONSE_NOT_FOUND;
}

CfResult CheckSingleCertByOcsp(X509 *cert,
    const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams,
    CertVerifyResultInner *result)
{
    X509 *issuer = opensslParams->issuer;
    bool issuerFromStore = false;

    // If issuer not found in certChain, try to get from store
    if (issuer == NULL) {
        CfResult ret = GetIssuerFromStore(cert, opensslParams->store, &issuer, result);
        if (ret != CF_SUCCESS) {
            return ret;
        }
        issuerFromStore = true;
    }

    const HcfX509CertRevokedParams *revo = params->revokedParams;
    // Step 1: Check local OCSP responses
    for (uint32_t i = 0; i < revo->ocspResponses.count; i++) {
        if (revo->ocspResponses.data[i].data == NULL || revo->ocspResponses.data[i].size == 0) {
            continue;
        }
        CfResult ret = VerifyOcspResponseForCert(cert, issuer,
            &revo->ocspResponses.data[i], opensslParams, result);
        // Only CF_ERR_OCSP_RESPONSE_NOT_FOUND means try next response,
        // all other results are definitive and should return immediately.
        if (ret != CF_ERR_OCSP_RESPONSE_NOT_FOUND) {
            if (issuerFromStore) {
                X509_free(issuer);
            }
            return ret;
        }
    }

    // Step 2: Try revocation cache if enabled
    if (opensslParams->cacheEnabled) {
        CfResult res = TryOcspCache(cert, issuer, opensslParams, result);
        if (res != CF_ERR_OCSP_RESPONSE_NOT_FOUND) {
            if (issuerFromStore) {
                X509_free(issuer);
            }
            return res;
        }
    }

    // Step 3: Try online OCSP check if allowed
    if (revo->allowOcspCheckOnline) {
        ERR_clear_error();
        CfResult res = PerformOnlineOcspCheck(cert, issuer, params, opensslParams, result);
        if (issuerFromStore) {
            X509_free(issuer);
        }
        return res;
    }

    // Step 4: No OCSP response available
    if (issuerFromStore) {
        X509_free(issuer);
    }
    RETURN_VERIFY_ERROR(CF_ERR_OCSP_RESPONSE_NOT_FOUND, "OCSP response not found.", result);
}
