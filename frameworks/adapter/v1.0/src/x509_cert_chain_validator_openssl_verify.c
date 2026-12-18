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
#include "x509_cert_chain_validator_openssl_verify.h"
#include "x509_cert_chain_validator_openssl_ocsp.h"

static CfResult DownloadCertFromAiaUrl(const char *url, X509 **cert)
{
    ERR_clear_error();
    *cert = X509_load_http(url, NULL, NULL, DOWNLOAD_TIMEOUT_SECONDS);
    if (*cert != NULL) {
        LOGI("Cert download successful, URL: %{public}s", url);
        return CF_SUCCESS;
    }
    LOGW("Failed to download the cert, URL: %{public}s, errno: %{public}d", url, errno);
    unsigned long err = ERR_peek_error();
    int reason = ERR_GET_REASON(err);
    if (reason == BIO_R_CONNECT_TIMEOUT || reason == BIO_R_TRANSFER_TIMEOUT) {
        return CF_ERR_NETWORK_TIMEOUT;
    }
    return CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
}

static CfResult TryDownloadFromSingleAia(ACCESS_DESCRIPTION *ad, uint32_t *remainingCount, X509 **cert)
{
    if (ad == NULL || ad->method == NULL || ad->location == NULL || remainingCount == NULL) {
        return CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    }
    if (OBJ_obj2nid(ad->method) != NID_ad_ca_issuers) {
        return CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    }
    if (ad->location->type != GEN_URI) {
        return CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    }
    ASN1_IA5STRING *uri = ad->location->d.uniformResourceIdentifier;
    if (uri == NULL || uri->data == NULL) {
        return CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    }
    int len = ASN1_STRING_length(uri);
    if (len <= 0) {
        return CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    }
    char *url = (char *)CfMallocEx(len + 1);
    if (url == NULL) {
        return CF_ERR_MALLOC;
    }
    (void)memcpy_s(url, len, uri->data, len);
    url[len] = '\0';

    (*remainingCount)--;
    CfResult res = DownloadCertFromAiaUrl(url, cert);
    CfFree(url);
    return res;
}

static CfResult CheckKeyUsage(X509 *x509, const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    if (params->keyUsage.count == 0) {
        return CF_SUCCESS;
    }
    uint32_t keyUsage = X509_get_key_usage(x509);
    for (uint32_t i = 0; i < params->keyUsage.count; i++) {
        int32_t kuType = params->keyUsage.data[i];
        if (kuType < 0 || (uint32_t)kuType >= MAX_KEYUSAGE_COUNT) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "Invalid key usage type.", result);
        }
        uint32_t kuBit = KEYUSAGE_TO_OPENSSL_MAP[kuType];
        if (!(keyUsage & kuBit)) {
            RETURN_VERIFY_ERROR(CF_ERR_CERT_KEY_USAGE_MISMATCH,
                "The certificate key usage is not matched.", result);
        }
    }
    return CF_SUCCESS;
}

static CfResult CheckHostnames(X509 *x509, const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    if (params->hostnames.count == 0) {
        return CF_SUCCESS;
    }
    for (uint32_t i = 0; i < params->hostnames.count; i++) {
        if (X509_check_host(x509, params->hostnames.data[i], strlen(params->hostnames.data[i]), 0, NULL) == 1) {
            return CF_SUCCESS;
        }
    }
    RETURN_VERIFY_ERROR(CF_ERR_CERT_HOST_NAME_MISMATCH,
        "The certificate hostname is not matched.", result);
}

static CfResult CheckEmailAddresses(X509 *x509, const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    if (params->emailAddresses.count == 0) {
        return CF_SUCCESS;
    }
    for (uint32_t i = 0; i < params->emailAddresses.count; i++) {
        if (X509_check_email(x509, params->emailAddresses.data[i],
            strlen(params->emailAddresses.data[i]), 0) == 1) {
            return CF_SUCCESS;
        }
    }
    RETURN_VERIFY_ERROR(CF_ERR_CERT_EMAIL_MISMATCH,
        "The certificate email address is not matched.", result);
}

CfResult CheckCertValidatorExtensions(X509 *x509, const HcfX509CertValidatorParams *params,
    const HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result)
{
    CfResult res = CheckKeyUsage(x509, params, result);
    if (res != CF_SUCCESS) {
        return res;
    }

    res = CheckHostnames(x509, params, result);
    if (res != CF_SUCCESS) {
        return res;
    }

    res = CheckEmailAddresses(x509, params, result);
    if (res != CF_SUCCESS) {
        return res;
    }

    res = CheckIpAddresses(x509, params, result);
    if (res != CF_SUCCESS) {
        return res;
    }

    res = CheckExtendedKeyUsage(x509, params, result);
    if (res != CF_SUCCESS) {
        return res;
    }
    return CF_SUCCESS;
}

static CfResult GetX509FromHcfCertificate(const HcfCertificate *hcfCert, X509 **cert, bool isDup,
    CertVerifyResultInner *result)
{
    X509 *cert0 = GetX509FromHcfX509Certificate(hcfCert);
    if (cert0 == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "Failed to obtain the certificate to be verified.", result);
    }
    if (!isDup) {
        *cert = cert0;
        return CF_SUCCESS;
    }

    *cert = X509_dup(cert0);
    if (*cert == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_dup failed.", result);
    }
    return CF_SUCCESS;
}

static CfResult ConstructUntrustedStack(const HcfX509CertValidatorParams *params, STACK_OF(X509) **untrustedStack,
    bool isDup, CertVerifyResultInner *result)
{
    STACK_OF(X509) *tmpStack = sk_X509_new_null();
    if (tmpStack == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call sk_X509_new_null failed.", result);
    }
    for (uint32_t i = 0; i < params->untrustedCerts.count; i++) {
        X509 *untrustedX509 = NULL;
        CfResult ret = GetX509FromHcfCertificate((HcfCertificate *)params->untrustedCerts.data[i], &untrustedX509,
            isDup, result);
        if (ret != CF_SUCCESS) {
            sk_X509_pop_free(tmpStack, X509_free);
            return ret;
        }
        if (!isDup) {
            if (X509_up_ref(untrustedX509) != 1) {
                sk_X509_pop_free(tmpStack, X509_free);
                RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_up_ref failed.", result);
            }
        }

        if (!sk_X509_push(tmpStack, untrustedX509)) {
            sk_X509_pop_free(tmpStack, X509_free);
            X509_free(untrustedX509);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call sk_X509_push failed.", result);
        }
    }
    *untrustedStack = tmpStack;
    return CF_SUCCESS;
}

static CfResult ConstructTrustedStore(const HcfX509CertValidatorParams *params, X509_STORE **store, bool isDup,
    CertVerifyResultInner *result)
{
    X509_STORE *storeTmp = X509_STORE_new();
    if (storeTmp == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_STORE_new failed.", result);
    }

    for (uint32_t i = 0; i < params->trustedCerts.count; i++) {
        X509 *cert = NULL;
        CfResult ret = GetX509FromHcfCertificate((HcfCertificate *)params->trustedCerts.data[i], &cert, isDup, result);
        if (ret != CF_SUCCESS) {
            X509_STORE_free(storeTmp);
            return ret;
        }
        int res = X509_STORE_add_cert(storeTmp, cert);
        if (isDup) {
            X509_free(cert);
        }
        if (res != 1) {
            X509_STORE_free(storeTmp);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_STORE_add_cert failed.", result);
        }
    }

    if (params->trustSystemCa) {
        int loadRet = X509_STORE_load_locations(storeTmp, NULL, CERT_VERIFY_DIR);
        if (loadRet != 1) {
            X509_STORE_free(storeTmp);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Set CERT_VERIFY_DIR failed.", result);
        }
        loadRet = X509_STORE_load_locations(storeTmp, NULL, SYSTEM_GM_CERT_DIR);
        if (loadRet != 1) {
            X509_STORE_free(storeTmp);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Set SYSTEM_GM_CERT_DIR failed.", result);
        }
    }

    for (uint32_t i = 0; i < params->trustCertPath.count; i++) {
        const char *path = params->trustCertPath.data[i];
        if (path == NULL) {
            continue;
        }
        int loadRet = X509_STORE_load_locations(storeTmp, NULL, path);
        if (loadRet != 1) {
            X509_STORE_free(storeTmp);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_STORE_load_locations for trustCertPath failed.",
                result);
        }
    }
    *store = storeTmp;
    return CF_SUCCESS;
}

static CfResult BuildSystemCaStore(X509_STORE **store, CertVerifyResultInner *result)
{
    X509_STORE *storeTmp = X509_STORE_new();
    if (storeTmp == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_STORE_new failed when build system CA store.", result);
    }
    if (X509_STORE_load_locations(storeTmp, NULL, CERT_VERIFY_DIR) != 1 ||
        X509_STORE_load_locations(storeTmp, NULL, SYSTEM_GM_CERT_DIR) != 1) {
        X509_STORE_free(storeTmp);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Load system CA dir failed.", result);
    }
    *store = storeTmp;
    return CF_SUCCESS;
}

bool IsTrustAnchorSystemCa(STACK_OF(X509) *certChain, X509_STORE *systemCaStore)
{
    if (certChain == NULL || systemCaStore == NULL) {
        return false;
    }
    int num = sk_X509_num(certChain);
    if (num <= 0) {
        return false;
    }
    X509 *anchor = sk_X509_value(certChain, num - 1);
    if (anchor == NULL) {
        return false;
    }
    STACK_OF(X509_OBJECT) *objs = X509_STORE_get0_objects(systemCaStore);
    if (objs == NULL) {
        return false;
    }
    int objNum = sk_X509_OBJECT_num(objs);
    for (int i = 0; i < objNum; i++) {
        X509_OBJECT *obj = sk_X509_OBJECT_value(objs, i);
        if (obj == NULL || X509_OBJECT_get_type(obj) != X509_LU_X509) {
            continue;
        }
        X509 *ca = X509_OBJECT_get0_X509(obj);
        if (ca != NULL && X509_cmp(anchor, ca) == 0) {
            return true;
        }
    }
    return false;
}

static CfResult ConvertTimeStrToTimeT(const char *timeStr, time_t *result, CertVerifyResultInner *resultInner)
{
    struct tm tm;
    time_t ret = 0;
    ASN1_TIME *asn1Time = ASN1_TIME_new();
    if (asn1Time == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call ASN1_TIME_new failed.", resultInner);
    }

    if (ASN1_TIME_set_string(asn1Time, timeStr) != 1) {
        ASN1_TIME_free(asn1Time);
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "Invalid time string.", resultInner);
    }

    if (ASN1_TIME_to_tm(asn1Time, &tm) != 1) {
        ASN1_TIME_free(asn1Time);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call ASN1_TIME_to_tm failed.", resultInner);
    }
    ASN1_TIME_free(asn1Time);

    ret = timegm(&tm);
    if (ret == -1) {
        LOGE("Call timegm failed, errno = %{public}d.", errno);
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "Call timegm failed.", resultInner);
    }
    *result = ret;
    return CF_SUCCESS;
}

void FreeOpenSSLParams(HcfX509CertValidatorOpenSSLParams *opensslParams)
{
    if (opensslParams == NULL) {
        return;
    }
    /* Note: opensslParams->cert is obtained from GetX509FromHcfX509Certificate which doesn't increment
     * refcount. The original HcfX509Certificate owns this reference, so we should NOT free it here. */
    if (opensslParams->certDup) {
        X509_free(opensslParams->cert);
    }
    opensslParams->cert = NULL;
    if (opensslParams->store != NULL) {
        X509_STORE_free(opensslParams->store);
        opensslParams->store = NULL;
    }
    if (opensslParams->untrustedCertStack != NULL) {
        sk_X509_pop_free(opensslParams->untrustedCertStack, X509_free);
        opensslParams->untrustedCertStack = NULL;
    }
    if (opensslParams->systemCaStore != NULL) {
        X509_STORE_free(opensslParams->systemCaStore);
        opensslParams->systemCaStore = NULL;
    }
}

static CfResult ParseIgnoreErrs(const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *resultInner)
{
    if (params->ignoreErrs.data == NULL || params->ignoreErrs.count == 0) {
        return CF_SUCCESS;
    }
    if (params->ignoreErrs.count > MAX_IGNORE_ERR_COUNT) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "Invalid ignoreErrs count, max count is 8.", resultInner);
    }
    opensslParams->ignoreOcspRespNotFound = false;
    opensslParams->ignoreCrlNotFound = false;
    opensslParams->ignoreNetworkTimeout = false;
    uint32_t pos = 0;
    for (uint32_t i = 0; i < params->ignoreErrs.count; i++) {
        if (params->ignoreErrs.data[i] == OCSP_RESPONSE_NOT_FOUND) {
            opensslParams->ignoreOcspRespNotFound = true;
            continue;
        }
        if (params->ignoreErrs.data[i] == CRL_NOT_FOUND) {
            opensslParams->ignoreCrlNotFound = true;
            continue;
        }
        if (params->ignoreErrs.data[i] == NETWORK_TIMEOUT) {
            opensslParams->ignoreNetworkTimeout = true;
            continue;
        }
        uint32_t j;
        for (j = 0; j < sizeof(X509_VERIFY_IGNORE_ERR_MAP) / sizeof(X509_VERIFY_IGNORE_ERR_MAP[0]); j++) {
            if (params->ignoreErrs.data[i] == X509_VERIFY_IGNORE_ERR_MAP[j].result) {
                opensslParams->ignoreErrs[pos++] = X509_VERIFY_IGNORE_ERR_MAP[j].errCode;
                break;
            }
        }
        if (j == sizeof(X509_VERIFY_IGNORE_ERR_MAP) / sizeof(X509_VERIFY_IGNORE_ERR_MAP[0])) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "Invalid ignoreErrs, only support CERT_NOT_YET_VALID, "\
                "CERT_HAS_EXPIRED, CRL_NOT_YET_VALID, CRL_HAS_EXPIRED, CRL_NOT_FOUND, "\
                "CERT_UNKNOWN_CRITICAL_EXTENSION, OCSP_RESPONSE_NOT_FOUND and NETWORK_TIMEOUT.", resultInner);
        }
    }
    opensslParams->ignoreErrs[pos] = 0;
    return CF_SUCCESS;
}

static void SetupRevocationCache(const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result)
{
#ifndef ARKUI_X_TARGET
    if (params->revokedParams != NULL && params->revokedParams->enableRevocationCache && params->trustSystemCa) {
        CfResult ret = BuildSystemCaStore(&opensslParams->systemCaStore, result);
        if (ret == CF_SUCCESS) {
            opensslParams->cacheEnabled = true;
        } else {
            opensslParams->cacheEnabled = false;
            opensslParams->systemCaStore = NULL;
        }
    }
#else
    (void)params;
    (void)opensslParams;
    (void)result;
    opensslParams->cacheEnabled = false;
#endif
}

static bool HasRevocationFlag(const HcfX509CertRevokedParams *revo, int32_t flag)
{
    if (revo == NULL) {
        return false;
    }
    for (uint32_t i = 0; i < revo->revocationFlags.count; i++) {
        if (revo->revocationFlags.data[i] == flag) {
            return true;
        }
    }
    return false;
}

CfResult ParseOpenSSLParams(const HcfX509Certificate *x509Cert, const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result)
{
    if (params->userId.data != NULL && params->userId.size != 0) {
        opensslParams->certDup = true;
    }

    /* Get X509 from HcfX509Certificate */
    CfResult ret = GetX509FromHcfCertificate((HcfCertificate *)x509Cert, &opensslParams->cert, opensslParams->certDup,
        result);
    if (ret != CF_SUCCESS) {
        return ret;
    }

    /* Construct trusted store */
    ret = ConstructTrustedStore(params, &opensslParams->store, opensslParams->certDup, result);
    if (ret != CF_SUCCESS) {
        return ret;
    }

    /* Construct untrusted cert stack */
    ret = ConstructUntrustedStack(params, &opensslParams->untrustedCertStack, opensslParams->certDup, result);
    if (ret != CF_SUCCESS) {
        LOGE("Failed to construct untrusted stack.");
        return ret;
    }

    /* Parse date if needed */
    if (params->validateDate && params->date != NULL) {
        ret = ConvertTimeStrToTimeT(params->date, &opensslParams->date, result);
        if (ret != CF_SUCCESS) {
            LOGE("Failed to convert date string to time_t.");
            return ret;
        }
    }

    /* Parse revocation check flags if revokedParams exists */
    if (params->revokedParams != NULL) {
        opensslParams->crlCheck = HasRevocationFlag(params->revokedParams, CERT_REVOCATION_CRL_CHECK);
        opensslParams->ocspCheck = HasRevocationFlag(params->revokedParams, CERT_REVOCATION_OCSP_CHECK);
        opensslParams->preferOcsp = HasRevocationFlag(params->revokedParams, CERT_REVOCATION_PREFER_OCSP);
        opensslParams->revocationCheckAll = HasRevocationFlag(params->revokedParams, CERT_REVOCATION_CHECK_ALL_CERT);
        if (!opensslParams->crlCheck && !opensslParams->ocspCheck) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK,
                "If enabling revocation checking CERT_REVOCATION_CRL_CHECK or CERT_REVOCATION_OCSP_CHECK must be set.",
                result);
        }
    }

    /* Parse ignoreErrs */
    if (params->ignoreErrs.data != NULL && params->ignoreErrs.count != 0) {
        ret = ParseIgnoreErrs(params, opensslParams, result);
        if (ret != CF_SUCCESS) {
            return ret;
        }
    }

    /* Revocation cache: parameter-level enable condition */
    SetupRevocationCache(params, opensslParams, result);
    return CF_SUCCESS;
}

static CfResult DownloadAndAddIntermediateCert(X509 *lastCert, STACK_OF(X509) *untrustedStack,
    CertVerifyResultInner *result)
{
    AUTHORITY_INFO_ACCESS *infoAccess = X509_get_ext_d2i(lastCert, NID_info_access, NULL, NULL);
    if (infoAccess == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, "No AIA extension found in certificate.",
            result);
    }

    X509 *downloadedCert = NULL;
    CfResult res = CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    int num = sk_ACCESS_DESCRIPTION_num(infoAccess);
    if (num <= 0) {
        AUTHORITY_INFO_ACCESS_free(infoAccess);
        RETURN_VERIFY_ERROR(CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, "No AIA extension found in certificate.",
            result);
    }
    uint32_t remainingCount = MAX_INFO_ACCESS_TRAVERSE_COUNT;
    for (int i = 0; i < num && remainingCount > 0; i++) {
        ACCESS_DESCRIPTION *ad = sk_ACCESS_DESCRIPTION_value(infoAccess, i);
        res = TryDownloadFromSingleAia(ad, &remainingCount, &downloadedCert);
        if (res == CF_SUCCESS || res == CF_ERR_MALLOC) {
            break;
        }
    }
    AUTHORITY_INFO_ACCESS_free(infoAccess);
    if (res == CF_SUCCESS) {
        if (!sk_X509_push(untrustedStack, downloadedCert)) {
            X509_free(downloadedCert);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to add downloaded certificate to stack.", result);
        }
        return CF_SUCCESS;
    } else if (res == CF_ERR_MALLOC) {
        RETURN_VERIFY_ERROR(CF_ERR_MALLOC, "Failed to malloc when downloaded certificate.", result);
    } else if (res == CF_ERR_NETWORK_TIMEOUT) {
        RETURN_VERIFY_ERROR(CF_ERR_NETWORK_TIMEOUT, "Network timeout when downloading intermediate certificate.",
            result);
    } else {
        RETURN_VERIFY_ERROR(res, "Failed to download intermediate certificate from AIA.", result);
    }
}

static CfResult SetUserId(X509_STORE_CTX *verifyCtx)
{
    STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(verifyCtx);
    if (chain == NULL) {
        return CF_SUCCESS;
    }

    CfBlob *userId = (CfBlob *)X509_STORE_CTX_get_app_data(verifyCtx);
    if (userId == NULL) {
        return CF_SUCCESS;
    }
    if (userId->data == NULL || userId->size == 0) {
        return CF_SUCCESS;
    }

    CertVerifyResultInner *result = (CertVerifyResultInner *)X509_STORE_CTX_get_ex_data(verifyCtx, 1);
    if (result == NULL) {
        return CF_SUCCESS;
    }

    for (int i = 0; i < sk_X509_num(chain); i++) {
        X509 *cert = sk_X509_value(chain, i);
        if (X509_get0_distinguishing_id(cert) != NULL) {
            continue;
        }
        ASN1_OCTET_STRING *v = ASN1_OCTET_STRING_new();
        if (v == NULL) {
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "ASN1_OCTET_STRING_new failed when set user id.", result);
        }
        if (ASN1_OCTET_STRING_set(v, (unsigned char *)userId->data, (int)userId->size) != 1) {
            ASN1_OCTET_STRING_free(v);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "ASN1_OCTET_STRING_set failed when set user id.", result);
        }
        X509_set0_distinguishing_id(cert, v);
    }
    return CF_SUCCESS;
}

int VerifyCallback(int ret, X509_STORE_CTX *verifyCtx)
{
    CfResult cfRet = SetUserId(verifyCtx);
    if (cfRet != CF_SUCCESS) {
        return 0;
    }

    if (ret == 1) {
        return 1;
    }
    HcfX509CertValidatorOpenSSLParams *opensslParams =
        (HcfX509CertValidatorOpenSSLParams *)X509_STORE_CTX_get_ex_data(verifyCtx, USER_DATA_INDEX);
    if (opensslParams == NULL) {
        return ret;
    }
    int certVerifyResult = X509_STORE_CTX_get_error(verifyCtx);

    for (int i = 0; opensslParams->ignoreErrs[i] != 0; i++) {
        if (certVerifyResult == opensslParams->ignoreErrs[i]) {
            const char *errStr = X509_verify_cert_error_string(certVerifyResult);
            char subjectName[MAX_SUBJECT_NAME_LEN] = {0};
            char *subjectNamePtr = GetCertSubjectName(X509_STORE_CTX_get_current_cert(verifyCtx), subjectName,
                MAX_SUBJECT_NAME_LEN);
            if (subjectNamePtr == NULL) {
                continue;
            }
            LOGW("The \"%{public}s(%{public}d)\" error was ignored, current cert subject name: %{public}s", errStr,
                certVerifyResult, subjectNamePtr);
            return 1;
        }
    }
    return ret;
}

CfResult SetAppdata(X509_STORE_CTX *verifyCtx, const HcfX509CertValidatorOpenSSLParams *opensslParams,
    const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    int ret;
    if (opensslParams->ignoreErrs[0] != 0) {
        ret = X509_STORE_CTX_set_ex_data(verifyCtx, USER_DATA_INDEX, (void *)opensslParams);
        if (ret != 1) {
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call set app data(opensslParams) failed.", result);
        }
    }

    if (!opensslParams->certDup) {
        return CF_SUCCESS;
    }

    ret = X509_STORE_CTX_set_app_data(verifyCtx, (void *)&params->userId);
    if (ret != 1) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call set app data(userId) failed.", result);
    }

    ret = X509_STORE_CTX_set_ex_data(verifyCtx, 1, result);
    if (ret != 1) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call set ex data(result) failed.", result);
    }
    return CF_SUCCESS;
}

static CfResult SetSslPurposeIfNeeded(X509_STORE_CTX *verifyCtx, const HcfX509CertValidatorParams *params,
    CertVerifyResultInner *result)
{
    if (params->sslMode == SSL_MODE_SERVER || params->sslMode == SSL_MODE_CLIENT) {
        X509_VERIFY_PARAM *verifyParam = X509_STORE_CTX_get0_param(verifyCtx);
        int purpose = (params->sslMode == SSL_MODE_SERVER) ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT;
        if (verifyParam == NULL || X509_VERIFY_PARAM_set_purpose(verifyParam, purpose) != 1) {
            X509_STORE_CTX_free(verifyCtx);
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_VERIFY_PARAM_set_purpose failed.", result);
        }
    }
    return CF_SUCCESS;
}

static CfResult HandleCertChainVerifyFailure(X509_STORE_CTX *verifyCtx, CertVerifyResultInner *result)
{
    result->errCode = X509_STORE_CTX_get_error(verifyCtx);

    X509 *currentCert = X509_STORE_CTX_get_current_cert(verifyCtx);
    const char *opensslErrMsg = X509_verify_cert_error_string(result->errCode);
    result->errorMsg = opensslErrMsg;
    if (result->errorMsg == NULL) {
        result->errorMsg = "Certificate verification failed, unknown error code.";
    }
    AppendCertSubjectToErrorMsg(currentCert, result);
    CfResult ret = ConvertOpensslErrorMsgEx(result->errCode);

    if (result->lastCert != NULL) {
        X509_free(result->lastCert);
        result->lastCert = NULL;
    }
    if (currentCert != NULL) {
        if (X509_up_ref(currentCert) != 1) {
            /* Keep lastCert NULL on X509_up_ref failure so the intermediate CA
               download is skipped. */
            LOGE("Failed to up ref current cert");
            CfPrintOpensslError();
        } else {
            result->lastCert = currentCert;
        }
    }
    RETURN_VERIFY_ERROR(ret, result->errorMsg, result);
}

static CfResult ExecuteSingleVerification(HcfX509CertValidatorOpenSSLParams *opensslParams,
    const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    X509_STORE_CTX *verifyCtx = X509_STORE_CTX_new();
    if (verifyCtx == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_STORE_CTX_new failed.", result);
    }

    if (X509_STORE_CTX_init(verifyCtx, opensslParams->store, opensslParams->cert,
        opensslParams->untrustedCertStack) != 1) {
        X509_STORE_CTX_free(verifyCtx);
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_STORE_CTX_init failed.", result);
    }

    CfResult ret = SetAppdata(verifyCtx, opensslParams, params, result);
    if (ret != CF_SUCCESS) {
        X509_STORE_CTX_free(verifyCtx);
        return ret;
    }

    X509_STORE_CTX_set_verify_cb(verifyCtx, VerifyCallback);

    if (params->partialChain) {
        X509_STORE_CTX_set_flags(verifyCtx, X509_V_FLAG_PARTIAL_CHAIN);
    }

    ret = SetSslPurposeIfNeeded(verifyCtx, params, result);
    if (ret != CF_SUCCESS) {
        return ret;
    }

    if (params->validateDate == false) {
        X509_STORE_CTX_set_flags(verifyCtx, X509_V_FLAG_NO_CHECK_TIME);
    } else if (params->date != NULL) {
        X509_STORE_CTX_set_time(verifyCtx, 0, opensslParams->date);
    }

    if (X509_verify_cert(verifyCtx) == 1) {
        result->certChain = X509_STORE_CTX_get1_chain(verifyCtx);
        X509_STORE_CTX_free(verifyCtx);
        if (result->certChain == NULL) {
            RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Call X509_STORE_CTX_get1_chain failed.", result);
        }
        result->errorMsg = NULL;
        return CF_SUCCESS;
    }

    ret = HandleCertChainVerifyFailure(verifyCtx, result);
    X509_STORE_CTX_free(verifyCtx);
    return ret;
}

static CfResult AdjustCertChain(HcfX509CertValidatorOpenSSLParams *opensslParams,
    const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    if (params->partialChain == false || result->certChain == NULL) {
        return CF_SUCCESS;
    }

    int certChainSize = sk_X509_num(result->certChain);
    if (certChainSize <= 1) {
        return CF_SUCCESS;
    }

    /* When initiating partial certificate chain verification, check whether the issuer of the penultimate certificate
    in the chain is present in the storage area. If not, then the certificate to be verified must be in the trusted
    storage area, and the returned certificate chain should only include the certificate to be verified */
    X509 *cert = sk_X509_value(result->certChain, certChainSize - 1 - 1);
    X509 *issuer = NULL;
    CfResult ret = GetIssuerFromStore(cert, opensslParams->store, &issuer, result);
    X509_free(issuer);
    if (ret == CF_SUCCESS) {
        return CF_SUCCESS;
    } else if (ret == CF_ERR_CRYPTO_OPERATION) {
        sk_X509_pop_free(result->certChain, X509_free);
        result->certChain = NULL;
        RETURN_VERIFY_ERROR(CF_ERR_CRYPTO_OPERATION, "Failed to get issuer cert from store when adjust cert chain.",
            result);
    }
    for (int i = certChainSize - 1; i > 0; i--) {
        cert = sk_X509_delete(result->certChain, i);
        X509_free(cert);
    }
    return CF_SUCCESS;
}

CfResult BuildAndVerifyCertChain(HcfX509CertValidatorOpenSSLParams *opensslParams,
    const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    uint32_t remainingCount = MAX_TOTAL_DOWNLOAD_CERT_COUNT + 1;
    CfResult ret = CF_SUCCESS;
    while (remainingCount > 0) {
        ret = ExecuteSingleVerification(opensslParams, params, result);
        if (ret == CF_SUCCESS) {
            ret = AdjustCertChain(opensslParams, params, result);
            return ret;
        }

        if (ret != CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY) {
            return ret;
        }

        if (result->lastCert == NULL) {
            return ret;
        }

        if (!params->allowDownloadIntermediateCa) {
            return ret;
        }

        if (remainingCount == 1) {
            LOGW("The download certificate limit of 5 times has been reached");
            return ret;
        }

        remainingCount--;
        ret = DownloadAndAddIntermediateCert(result->lastCert, opensslParams->untrustedCertStack, result);
        if (ret != CF_SUCCESS) {
            AppendCertSubjectToErrorMsg(result->lastCert, result);
            return ret;
        }
    }
    return ret;
}
