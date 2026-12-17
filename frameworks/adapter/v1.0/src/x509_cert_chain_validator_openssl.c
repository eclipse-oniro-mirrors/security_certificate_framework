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
#include "x509_cert_chain_validator_openssl_crl.h"
#ifndef ARKUI_X_TARGET
#include "revocation_check.h"
#endif

static const char *GetX509CertChainValidatorClass(void)
{
    return X509_CERT_CHAIN_VALIDATOR_OPENSSL_CLASS;
}

static void DestroyX509CertChainValidator(CfObjectBase *self)
{
    if (self == NULL) {
        LOGE("Invalid params!");
        return;
    }
    if (!CfIsClassMatch(self, GetX509CertChainValidatorClass())) {
        LOGE("Class is not match.");
        return;
    }
    CfFree((HcfCertChainValidatorSpi *)self);
}

static CfResult InitX509Certs(const CfArray *certsList, CertsInfo **certs)
{
    uint32_t certsInfoLen = sizeof(CertsInfo) * certsList->count;
    CertsInfo *certsInfo = (CertsInfo *)CfMalloc(certsInfoLen, 0);
    if (certsInfo == NULL) {
        LOGE("Failed to new memory for cert info.");
        return CF_ERR_MALLOC;
    }
    for (uint32_t i = 0; i < certsList->count; ++i) {
        CertsInfo *info = &(certsInfo[i]);
        info->data = certsList->data[i].data;
        info->len = certsList->data[i].size;
    }
    *certs = certsInfo;
    return CF_SUCCESS;
}

static void FreeX509Certs(CertsInfo **certs, uint32_t certNum)
{
    if (certs == NULL) {
        LOGD("Input NULL certs, no need to free.");
        return;
    }
    for (uint32_t i = 0; i < certNum; ++i) {
        if ((*certs)[i].x509 != NULL) {
            X509_free((*certs)[i].x509);
            (*certs)[i].x509 = NULL;
        }
    }
    CfFree(*certs);
    *certs = NULL;
}

static X509 *GetX509Cert(const uint8_t *data, size_t len, enum CfEncodingFormat format)
{
    X509 *x509 = NULL;
    BIO *bio = BIO_new_mem_buf(data, len);
    if (bio == NULL) {
        LOGE("Failed to new memory for bio.");
        return NULL;
    }

    if (format == CF_FORMAT_DER) {
        x509 = d2i_X509_bio(bio, NULL);
    } else if (format == CF_FORMAT_PEM) {
        x509 = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    }

    BIO_free(bio);
    return x509;
}

static CfResult ValidateCertChainInner(CertsInfo *certs, uint32_t certNum)
{
    CfResult res = CF_SUCCESS;
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *verifyCtx = X509_STORE_CTX_new();
    do {
        if ((store == NULL) || (verifyCtx == NULL)) {
            LOGE("Failed to verify cert chain init.");
            res = CF_ERR_MALLOC;
            break;
        }

        for (uint32_t i = certNum - 1; i > 0; i--) { // certs[certNum - 1] represents the 0th cert.
            if (X509_STORE_add_cert(store, certs[i].x509) != CF_OPENSSL_SUCCESS) {
                LOGE("Failed to add cert to store.");
                CfPrintOpensslError();
                res = CF_ERR_MALLOC;
                break;
            }
        }
        if (res != CF_SUCCESS) {
            break;
        }
        /* Do not check cert validity against current time. */
        X509_STORE_set_flags(store, X509_V_FLAG_NO_CHECK_TIME);
        int32_t resOpenssl = X509_STORE_CTX_init(verifyCtx, store, certs[0].x509, NULL);
        if (resOpenssl != CF_OPENSSL_SUCCESS) {
            LOGE("Failed to init verify ctx.");
            res = CF_ERR_CRYPTO_OPERATION;
            CfPrintOpensslError();
            break;
        }
        resOpenssl = X509_verify_cert(verifyCtx);
        if (resOpenssl != CF_OPENSSL_SUCCESS) {
            int32_t errCode = X509_STORE_CTX_get_error(verifyCtx);
            const char *pChError = X509_verify_cert_error_string(errCode);
            LOGE("Failed to verify cert, openssl openssl error code = %{public}d, error msg:%{public}s.",
                errCode, pChError);
            res = ConvertOpensslErrorMsg(errCode);
            break;
        }
    } while (0);

    if (verifyCtx != NULL) {
        X509_STORE_CTX_free(verifyCtx);
    }
    if (store != NULL) {
        X509_STORE_free(store);
    }
    return res;
}

static CfResult ValidateCertChain(CertsInfo *certs, uint32_t certNum, enum CfEncodingFormat format)
{
    for (uint32_t i = 0; i < certNum; ++i) {
        X509 *x509 = GetX509Cert(certs[i].data, certs[i].len, format);
        if (x509 == NULL) {
            LOGE("Failed to convert cert blob to x509.");
            return CF_ERR_CRYPTO_OPERATION; /* X509 will be freed by caller func. */
        }
        certs[i].x509 = x509;
    }
    return ValidateCertChainInner(certs, certNum);
}

#ifndef ARKUI_X_TARGET
/* Expose parsed certs from CertsInfo[] to the generic revocation view. */
static X509 *CertsInfoCertGetter(const void *ctx, uint32_t index)
{
    return ((const CertsInfo *)ctx)[index].x509;
}

/* Run the force revocation policy check on already-parsed certs (X509 view).
 * Fail-closed: returns error on check failure. */
static CfResult CheckForceRevocationOnCertsInfo(const CertsInfo *certs, uint32_t count)
{
    CfResult revokeRes = RevocationCheckX509View(certs, count, CertsInfoCertGetter, NULL);
    if (revokeRes == CF_ERR_CERT_REVOKED) {
        LOGE("Certificate is force revoked by policy.");
        revokeRes = CF_ERR_CRYPTO_OPERATION;
    } else if (revokeRes != CF_SUCCESS) {
        LOGE("Force revocation check failed, res = %{public}d.", revokeRes);
    }
    return revokeRes;
}

/* Run the force revocation policy check on an X509 stack and map the outcome into
 * the inner verify result. Fail-closed: returns error on check failure. */
static CfResult ApplyForceRevocation(STACK_OF(X509) *chain, CertVerifyResultInner *result)
{
    int32_t blockedIndex = -1;
    CfResult revokeRes = RevocationCheckX509Stack(chain, &blockedIndex);
    if (revokeRes == CF_ERR_CERT_REVOKED) {
        if (blockedIndex >= 0) {
            LOGE("Certificate[%d] is force revoked by policy.", blockedIndex);
        } else {
            LOGE("Certificate is force revoked by policy.");
        }
        result->errorMsg = "Certificate is force revoked by policy.";
    } else if (revokeRes != CF_SUCCESS) {
        LOGE("Force revocation check failed, res = %{public}d.", revokeRes);
        result->errorMsg = "Force revocation check failed.";
    }
    return revokeRes;
}
#endif

static CfResult Validate(HcfCertChainValidatorSpi *self, const CfArray *certsList)
{
    if ((self == NULL) || (certsList == NULL) || (certsList->count <= 1)) {
        LOGE("Invalid input parameter.");
        return CF_INVALID_PARAMS;
    }
    if (!CfIsClassMatch((CfObjectBase *)self, GetX509CertChainValidatorClass())) {
        LOGE("Class is not match.");
        return CF_INVALID_PARAMS;
    }
    CertsInfo *certs = NULL;
    CfResult res = InitX509Certs(certsList, &certs);
    if (res != CF_SUCCESS) {
        LOGE("Failed to init certs, res = %{public}d.", res);
        return res;
    }
    res = ValidateCertChain(certs, certsList->count, certsList->format);
    if (res == CF_SUCCESS) {
#ifndef ARKUI_X_TARGET
        /* Force revocation check after chain validation passes.
         * The view-based entry point reuses the parsed certs (no temp array). */
        res = CheckForceRevocationOnCertsInfo(certs, certsList->count);
#endif
    } else {
        LOGE("Failed to validate cert chain, res = %{public}d.", res);
    }
    FreeX509Certs(&certs, certsList->count);
    return res;
}

static void SetVerifyErrorMsg(HcfCertVerifyResult *result, const char *msg)
{
    if (result == NULL || msg == NULL || result->error != NULL) {
        return;
    }
    HcfCertVerifyErrorResult *error = (HcfCertVerifyErrorResult *)CfMallocEx(sizeof(HcfCertVerifyErrorResult));
    if (error == NULL) {
        return;
    }
    (void)memset_s(error, sizeof(HcfCertVerifyErrorResult), 0, sizeof(HcfCertVerifyErrorResult));
    uint32_t len = (uint32_t)strlen(msg) + 1;
    error->errorMsg = (char *)CfMallocEx(len);
    if (error->errorMsg == NULL) {
        CfFree(error);
        return;
    }
    (void)memcpy_s(error->errorMsg, len, msg, len);
    result->error = error;
}

static void CopyVerifyErrorMsg(const CertVerifyResultInner *inner, HcfCertVerifyResult *result)
{
    if (inner->errorMsg == NULL) {
        return;
    }
    SetVerifyErrorMsg(result, inner->errorMsg);
    if (result->error == NULL || inner->revokedCert == NULL) {
        return;
    }

    HcfCertRevocationInfo *info = (HcfCertRevocationInfo *)CfMallocEx(sizeof(HcfCertRevocationInfo));
    if (info == NULL) {
        return;
    }
    (void)memset_s(info, sizeof(HcfCertRevocationInfo), 0, sizeof(HcfCertRevocationInfo));
    info->usedMethod = inner->usedMethod;
    info->revocationReason = inner->revocationReason;
    (void)memcpy_s(info->revocationTime, sizeof(info->revocationTime),
        inner->revocationTime, sizeof(info->revocationTime));

    X509 *revokedX509 = inner->revokedCert;
    if (X509ToHcfX509Certificate(revokedX509, &info->cert) != CF_SUCCESS) {
        info->cert = NULL;
    }
    result->error->revocationInfo = info;
}

static CfResult CheckTrustSourceParams(const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    if (params->trustedCerts.count == 0 && params->trustCertPath.count == 0 && params->trustSystemCa == false) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK,
            "Must set trustedCerts or trustCertPath, or set trustSystemCa to true.", result);
    }
    return CF_SUCCESS;
}

static CfResult CheckEnhancedCertParams(const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    if (params->trustCertPath.count > MAX_TRUST_CERT_PATH_COUNT) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "The number of trustCertPath cannot exceed 5.", result);
    }

    for (uint32_t i = 0; i < params->trustCertPath.count; i++) {
        if (params->trustCertPath.data[i] == NULL ||
            strlen(params->trustCertPath.data[i]) > MAX_TRUST_CERT_PATH_LENGTH) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK,
                "The length of trustCertPath cannot exceed 128.", result);
        }
    }

    if (params->ipAddresses.count > MAX_IP_ADDRESSES_COUNT) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "The number of ipAddresses cannot exceed 100.", result);
    }

    for (uint32_t i = 0; i < params->ipAddresses.count; i++) {
        if (params->ipAddresses.data[i] == NULL ||
            strlen(params->ipAddresses.data[i]) > MAX_IP_ADDRESS_LENGTH) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK,
                "The length of ipAddresses cannot exceed 45.", result);
        }
    }

    if (params->extendedKeyUsage.count > MAX_EXTENDED_KEY_USAGE_COUNT) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "The number of extendedKeyUsage cannot exceed 9.", result);
    }

    if (params->sslMode < SSL_MODE_NONE || params->sslMode > SSL_MODE_SERVER) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "The sslMode must be within the scope of HcfSslMode.", result);
    }
    return CF_SUCCESS;
}

static CfResult CheckCertValidatorParams(const HcfX509CertValidatorParams *params, CertVerifyResultInner *result)
{
    CfResult ret;
    if (params == NULL) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK,
            "The HcfX509CertValidatorParams parameter is null.", result);
    }

    ret = CheckTrustSourceParams(params, result);
    if (ret != CF_SUCCESS) {
        return ret;
    }

    if (params->keyUsage.count > MAX_KEYUSAGE_COUNT) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "The number of keyUsage cannot exceed 9.", result);
    }

    if (params->hostnames.count > MAX_HOSTNAMES_COUNT) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "The number of hostnames cannot exceed 100.", result);
    }

    if (params->emailAddresses.count > MAX_EMAIL_ADDRESS_COUNT) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "The number of emailAddresse cannot exceed 1.", result);
    }

    ret = CheckEnhancedCertParams(params, result);
    if (ret != CF_SUCCESS) {
        return ret;
    }

    if (params->revokedParams != NULL) {
        if (params->revokedParams->revocationFlags.count == 0 ||
            params->revokedParams->revocationFlags.count > MAX_REVOCATION_FLAG_COUNT) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK,
                "If enabling revocation checking, the length of revocationFlags must be in [1, 4].", result);
        }
    }

    if (params->revokedParams != NULL) {
        if (params->revokedParams->ocspDigest < OCSP_DIGEST_SHA1 ||
            params->revokedParams->ocspDigest > OCSP_DIGEST_SHA512) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK,
                "The ocspDigest must be within the scope of OcspDigest enumeration.", result);
        }
    }

    if (params->userId.data != NULL && (params->userId.size > MAX_USER_ID_LEN || params->userId.size == 0)) {
        RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK,
            "The length of optional userId must be in [1, 128].", result);
    }

    if (params->userId.data != NULL && params->userId.size != 0) {
        if (params->revokedParams != NULL) {
            RETURN_VERIFY_ERROR(CF_ERR_PARAMETER_CHECK, "If enabling revocation checking, cannot set userId.", result);
        }
    }

    return CF_SUCCESS;
}

CfResult FillVerifyCertResult(STACK_OF(X509) *verifiedChain, HcfCertVerifyResult *result)
{
    if (verifiedChain == NULL || sk_X509_num(verifiedChain) <= 0) {
        LOGE("Invalid verified chain.");
        SetVerifyErrorMsg(result, "Invalid verified chain.");
        return CF_ERR_CRYPTO_OPERATION;
    }

    uint32_t chainSize = (uint32_t)sk_X509_num(verifiedChain);

    result->certs.data = (HcfX509Certificate **)CfMallocEx(sizeof(HcfX509Certificate *) * chainSize);
    if (result->certs.data == NULL) {
        LOGE("Failed to allocate memory for certs data.");
        SetVerifyErrorMsg(result, "Failed to allocate memory for certs data.");
        return CF_ERR_MALLOC;
    }
    result->certs.count = 0;

    for (uint32_t i = 0; i < chainSize; i++) {
        X509 *vX509 = sk_X509_value(verifiedChain, i);
        HcfX509Certificate *hcfCert = NULL;
        CfResult ret = X509ToHcfX509Certificate(vX509, &hcfCert);
        if (ret != CF_SUCCESS) { // In theory, this should never fail, except in the case of insufficient memory.
            LOGE("Failed to convert x509 certificate to hcf certificate.");
            for (uint32_t j = 0; j < result->certs.count; j++) {
                CfObjDestroy(result->certs.data[j]);
                result->certs.data[j] = NULL;
            }
            CfFree(result->certs.data);
            result->certs.data = NULL;
            SetVerifyErrorMsg(result, "Failed to convert x509 certificate to hcf certificate.");
            return ret;
        }
        result->certs.data[result->certs.count] = hcfCert;
        result->certs.count++;
    }
    return CF_SUCCESS;
}

static CfResult ValidateX509CertParams(HcfCertChainValidatorSpi *self,
    HcfX509Certificate *x509Cert, HcfCertVerifyResult *result)
{
    if (self == NULL) {
        LOGE("The HcfCertChainValidatorSpi parameter is null.");
        return CF_ERR_PARAMETER_CHECK;
    }
    if (result == NULL) {
        LOGE("The result parameter is null.");
        return CF_ERR_PARAMETER_CHECK;
    }
    if (x509Cert == NULL) {
        LOGE("The x509Cert parameter is null.");
        SetVerifyErrorMsg(result, "The x509Cert parameter is null.");
        return CF_ERR_PARAMETER_CHECK;
    }
    if (result->certs.count != 0 || result->certs.data != NULL) {
        LOGE("The result parameter already contains data.");
        SetVerifyErrorMsg(result, "The result parameter already contains data.");
        return CF_ERR_PARAMETER_CHECK;
    }
    return CF_SUCCESS;
}

static CfResult FinishValidateX509Cert(CertVerifyResultInner *resultInner, HcfCertVerifyResult *result,
    CfResult res, HcfX509CertValidatorOpenSSLParams *opensslParams)
{
    FreeOpenSSLParams(opensslParams);
    if (res == CF_SUCCESS) {
        res = FillVerifyCertResult(resultInner->certChain, result);
    } else {
        CopyVerifyErrorMsg(resultInner, result);
    }
    if (resultInner->certChain != NULL) {
        sk_X509_pop_free(resultInner->certChain, X509_free);
    }
    if (resultInner->lastCert != NULL) {
        X509_free(resultInner->lastCert);
    }
    return res;
}

static CfResult ValidateX509Cert(HcfCertChainValidatorSpi *self, HcfX509Certificate *x509Cert,
    const HcfX509CertValidatorParams *params, HcfCertVerifyResult *result)
{
    CfResult res = ValidateX509CertParams(self, x509Cert, result);
    if (res != CF_SUCCESS) {
        return res;
    }

    CertVerifyResultInner resultInner = { 0 };
    res = CheckCertValidatorParams(params, &resultInner);
    if (res != CF_SUCCESS) {
        CopyVerifyErrorMsg(&resultInner, result);
        return res;
    }

    /* Parse all OpenSSL params including the cert to be verified */
    HcfX509CertValidatorOpenSSLParams opensslParams;
    (void)memset_s(&opensslParams, sizeof(opensslParams), 0, sizeof(opensslParams));
    res = ParseOpenSSLParams(x509Cert, params, &opensslParams, &resultInner);
    if (res != CF_SUCCESS) {
        CopyVerifyErrorMsg(&resultInner, result);
        FreeOpenSSLParams(&opensslParams);
        return res;
    }

    /* Check certificate extensions */
    res = CheckCertValidatorExtensions(opensslParams.cert, params, &opensslParams, &resultInner);
    if (res != CF_SUCCESS) {
        CopyVerifyErrorMsg(&resultInner, result);
        FreeOpenSSLParams(&opensslParams);
        return res;
    }

    ERR_clear_error();
    res = BuildAndVerifyCertChain(&opensslParams, params, &resultInner);
    if (res == CF_SUCCESS && opensslParams.cacheEnabled &&
        (resultInner.certChain == NULL ||
        !IsTrustAnchorSystemCa(resultInner.certChain, opensslParams.systemCaStore))) {
        opensslParams.cacheEnabled = false;
    }
    if (res == CF_SUCCESS && params->revokedParams != NULL) {
        res = PerformRevocationCheck(&resultInner, params, &opensslParams);
    }

#ifndef ARKUI_X_TARGET
    if (res == CF_SUCCESS) {
        /* Force revocation check after CRL/OCSP passes. Reuses the parsed chain. */
        res = ApplyForceRevocation(resultInner.certChain, &resultInner);
    }
#endif

    return FinishValidateX509Cert(&resultInner, result, res, &opensslParams);
}

CfResult HcfCertChainValidatorSpiCreate(HcfCertChainValidatorSpi **spi)
{
    if (spi == NULL) {
        LOGE("Invalid params, spi is null!");
        return CF_INVALID_PARAMS;
    }
    HcfCertChainValidatorSpi *validator = (HcfCertChainValidatorSpi *)CfMalloc(sizeof(HcfCertChainValidatorSpi), 0);
    if (validator == NULL) {
        LOGE("Failed to allocate certChain validator spi object memory!");
        return CF_ERR_MALLOC;
    }
    validator->base.getClass = GetX509CertChainValidatorClass;
    validator->base.destroy = DestroyX509CertChainValidator;
    validator->engineValidate = Validate;
    validator->engineValidateX509Cert = ValidateX509Cert;

    *spi = validator;
    return CF_SUCCESS;
}
