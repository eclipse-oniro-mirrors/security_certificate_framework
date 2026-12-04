/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "revocation_check.h"

#include <string.h>

#include "cf_blob.h"
#include "cf_log.h"
#include "cf_memory.h"
#include "cf_result.h"
#include "securec.h"

#include "openssl/sha.h"
#include "openssl/x509.h"
#include "openssl/x509v3.h"

#include "revocation_cache.h"

static bool GetCertDer(HcfX509Certificate *cert, CfEncodingBlob *encoded)
{
    encoded->data = NULL;
    encoded->len = 0;
    encoded->encodingFormat = CF_FORMAT_DER;
    CfResult ret = cert->base.getEncoded((HcfCertificate *)cert, encoded);
    if (ret != CF_SUCCESS || encoded->data == NULL || encoded->len == 0) {
        LOGW("revocation: get cert encoded failed, ret=%d", ret);
        if (encoded->data != NULL) {
            CF_FREE_PTR(encoded->data);
        }
        return false;
    }
    return true;
}

static X509 *ParseX509FromDer(const CfEncodingBlob *encoded)
{
    const uint8_t *p = encoded->data;
    X509 *x509 = d2i_X509(NULL, &p, (long)encoded->len);
    if (x509 == NULL) {
        LOGW("revocation: d2i_X509 failed");
    }
    return x509;
}

static bool ComputeSpkiSha256(X509 *x509, uint8_t *digestOut)
{
    EVP_PKEY *pkey = X509_get0_pubkey(x509);
    if (pkey == NULL) {
        LOGW("revocation: X509_get0_pubkey failed");
        return false;
    }
    unsigned char *spkiDer = NULL;
    int spkiLen = i2d_PUBKEY(pkey, &spkiDer);
    if (spkiLen <= 0) {
        OPENSSL_free(spkiDer);
        LOGW("revocation: i2d_PUBKEY failed");
        return false;
    }
    SHA256(spkiDer, (size_t)spkiLen, digestOut);
    OPENSSL_free(spkiDer);
    return true;
}

/* Extract the AKI keyIdentifier. *hasAki stays false for the normal "skip"
 * cases (no AKI extension, no keyIdentifier, or a non-20-byte keyId). Returns
 * CF_ERR_CRYPTO_OPERATION when the extension is present but cannot be decoded
 * or the keyId cannot be copied, so callers can fail closed. */
static CfResult ExtractAkiKeyId(X509 *x509, uint8_t *akiOut, bool *hasAki)
{
    *hasAki = false;
    int idx = -1;
    AUTHORITY_KEYID *akid = X509_get_ext_d2i(x509, NID_authority_key_identifier, NULL, &idx);
    if (akid == NULL) {
        if (idx < 0) {
            LOGD("revocation: cert has no AKI keyIdentifier, skip type2");
            return CF_SUCCESS;
        }
        LOGE("revocation: AKI extension decode failed at ext index %d", idx);
        return CF_ERR_CRYPTO_OPERATION;
    }
    ASN1_OCTET_STRING *keyid = akid->keyid;
    if (keyid == NULL) {
        LOGD("revocation: cert has no AKI keyIdentifier, skip type2");
        AUTHORITY_KEYID_free(akid);
        return CF_SUCCESS;
    }
    CfResult res = CF_SUCCESS;
    if (keyid->length == REVOCATION_AKI_LEN) {
        if (keyid->data == NULL ||
            memcpy_s(akiOut, REVOCATION_AKI_LEN, keyid->data, REVOCATION_AKI_LEN) != EOK) {
            LOGE("revocation: AKI keyId is empty or memcpy_s failed");
            res = CF_ERR_CRYPTO_OPERATION;
        } else {
            *hasAki = true;
        }
    } else {
        LOGW("revocation: AKI keyId length=%d (expect %d), skip", keyid->length, REVOCATION_AKI_LEN);
    }
    AUTHORITY_KEYID_free(akid);
    return res;
}

/* Number of digits in the UTCTime date part (YYMMDD). */
#define REVOCATION_UTCTIME_DATE_DIGITS 6

static bool IsAllDigits(const char *str, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) {
        if (str[i] < '0' || str[i] > '9') {
            return false;
        }
    }
    return true;
}

/* Parse UTCTime (YYMMDD...) into YYYYMMDD string (9 bytes with NUL) */
static bool ParseUtcTime(const char *date, char *yyyyMmDd)
{
    uint32_t yy = (uint32_t)((date[0] - '0') * REVOCATION_DECIMAL_BASE + (date[1] - '0'));
    uint32_t year = (yy >= REVOCATION_UTCTIME_YEAR_THRESHOLD) ?
        (REVOCATION_YEAR_BASE_1900 + yy) : (REVOCATION_YEAR_BASE_2000 + yy);
    if (snprintf_s(yyyyMmDd, REVOCATION_DATE_STR_LEN + 1, REVOCATION_DATE_STR_LEN,
        "%04u%c%c%c%c", year, date[2], date[3], date[4], date[5]) < 0) {
        LOGW("revocation: snprintf_s UTCTime failed");
        return false;
    }
    return true;
}

/* Parse GeneralizedTime (YYYYMMDD...) into YYYYMMDD string (9 bytes with NUL) */
static bool ParseGeneralizedTime(const char *date, char *yyyyMmDd)
{
    if (memcpy_s(yyyyMmDd, REVOCATION_DATE_STR_LEN + 1, date, REVOCATION_DATE_STR_LEN) != EOK) {
        LOGW("revocation: memcpy_s GeneralizedTime failed");
        return false;
    }
    yyyyMmDd[REVOCATION_DATE_STR_LEN] = '\0';
    return true;
}

/* Extract notBefore as YYYYMMDD string (9 bytes with NUL) for string comparison.
 * Any failure here is a certificate processing failure: the caller fails closed. */
static bool GetNotBeforeDateStr(X509 *x509, char *yyyyMmDd)
{
    ASN1_TIME *notBefore = X509_get_notBefore(x509);
    if (notBefore == NULL) {
        LOGE("revocation: notBefore is null, fail closed");
        return false;
    }
    const char *date = (const char *)ASN1_STRING_get0_data(notBefore);
    int dateLen = ASN1_STRING_length(notBefore);
    if (date == NULL || dateLen == 0) {
        LOGE("revocation: notBefore data is empty, fail closed");
        return false;
    }
    if (dateLen == REVOCATION_UTCTIME_LEN) {
        if (!IsAllDigits(date, REVOCATION_UTCTIME_DATE_DIGITS)) {
            LOGE("revocation: UTCTime contains non-digit chars, fail closed");
            return false;
        }
        return ParseUtcTime(date, yyyyMmDd);
    }
    if (dateLen == REVOCATION_GENERALIZEDTIME_LEN) {
        if (!IsAllDigits(date, REVOCATION_DATE_STR_LEN)) {
            LOGE("revocation: GeneralizedTime contains non-digit chars, fail closed");
            return false;
        }
        return ParseGeneralizedTime(date, yyyyMmDd);
    }
    LOGE("revocation: notBefore dateLen=%d unsupported, fail closed", dateLen);
    return false;
}

/* Lookup keys derived from one certificate. They are computed once and reused
 * against both the user and the cloud cache to avoid hashing the SPKI (and
 * parsing the AKI) once per policy source. */
typedef struct {
    bool hasSpki;
    uint8_t spki[REVOCATION_HASH_LEN];
    bool hasAki;
    uint8_t aki[REVOCATION_AKI_LEN];
    char notBefore[REVOCATION_DATE_BUF_LEN];
} RevocationCertKeys;

static CfResult DeriveCertKeys(X509 *x509, bool needSpki, bool needAki, RevocationCertKeys *keys)
{
    keys->hasSpki = false;
    keys->hasAki = false;
    if (needSpki) {
        if (!ComputeSpkiSha256(x509, keys->spki)) {
            LOGE("revocation: compute spki sha256 failed, fail closed");
            return CF_ERR_CRYPTO_OPERATION;
        }
        keys->hasSpki = true;
    }
    if (needAki) {
        CfResult res = ExtractAkiKeyId(x509, keys->aki, &keys->hasAki);
        if (res != CF_SUCCESS) {
            return res;
        }
        if (keys->hasAki && !GetNotBeforeDateStr(x509, keys->notBefore)) {
            /* notBefore processing failure is fail-closed. */
            keys->hasAki = false;
            return CF_ERR_CRYPTO_OPERATION;
        }
    }
    return CF_SUCCESS;
}

static bool MatchCertKeys(const RevocationCache *cache, const RevocationCertKeys *keys)
{
    if (cache == NULL) {
        return false;
    }
    if (keys->hasSpki && RevocationCacheMatchSpki(cache, keys->spki)) {
        return true;
    }
    return keys->hasAki && RevocationCacheMatchAki(cache, keys->aki, keys->notBefore);
}

static void FreeX509Array(X509 **x509s, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++) {
        if (x509s[i] != NULL) {
            X509_free(x509s[i]);
        }
    }
    CF_FREE_PTR(x509s);
}

CfResult RevocationHcfCertToX509(HcfX509Certificate *cert, X509 **x509Out)
{
    if (cert == NULL || x509Out == NULL) {
        return CF_INVALID_PARAMS;
    }
    *x509Out = NULL;
    CfEncodingBlob encoded = { 0 };
    if (!GetCertDer(cert, &encoded)) {
        return CF_ERR_CRYPTO_OPERATION;
    }
    X509 *x509 = ParseX509FromDer(&encoded);
    CF_FREE_PTR(encoded.data);
    if (x509 == NULL) {
        LOGE("revocation: parse x509 from der failed, fail closed");
        return CF_ERR_CRYPTO_OPERATION;
    }
    *x509Out = x509;
    return CF_SUCCESS;
}

/* Build the X509 array (no lock needed). A certificate that fails to convert is
 * a processing failure and is returned to the caller (fail-closed); NULL slots
 * have no certificate to process and are skipped. The array is freed on error. */
static CfResult BuildX509Array(const HcfX509CertificateArray *certs, X509 ***x509sOut, uint32_t *countOut)
{
    *x509sOut = NULL;
    *countOut = 0;
    if (certs->count > (uint32_t)(MAX_MEMORY_SIZE / sizeof(X509 *))) {
        LOGE("revocation: cert count=%u exceeds limit", certs->count);
        return CF_ERR_MALLOC;
    }
    X509 **x509s = (X509 **)CfMalloc(certs->count * sizeof(X509 *), 0);
    if (x509s == NULL) {
        LOGE("revocation: malloc x509s array failed");
        return CF_ERR_MALLOC;
    }
    for (uint32_t i = 0; i < certs->count; i++) {
        if (certs->data[i] == NULL) {
            LOGW("revocation: cert[%u] is null, skip", i);
            continue;
        }
        CfResult res = RevocationHcfCertToX509(certs->data[i], &x509s[i]);
        if (res != CF_SUCCESS) {
            LOGE("revocation: convert cert[%u] failed, fail closed, res = %{public}d", i, res);
            FreeX509Array(x509s, certs->count);
            return res;
        }
    }
    *x509sOut = x509s;
    *countOut = certs->count;
    return CF_SUCCESS;
}

/* Non-owning view over a caller-owned certificate container. */
typedef struct RevocationCertView {
    const void *ctx;
    uint32_t count;
    RevocationCertGetter getter;
} RevocationCertView;

static X509 *ArrayCertGetter(const void *ctx, uint32_t index)
{
    return ((X509 **)ctx)[index];
}

static X509 *StackCertGetter(const void *ctx, uint32_t index)
{
    return sk_X509_value((STACK_OF(X509) *)ctx, (int)index);
}

/* Phase 1+2: check staleness under the read lock (contention-free for the common
 * case) and only contend for the write lock when a refresh is needed. */
static void RefreshIfStale(RevocationSource src)
{
    const RevocationCache *cache = RevocationCacheAcquireRead(src);
    bool stale = RevocationCacheIsStale(cache);
    RevocationCacheReleaseRead(src);
    if (!stale) {
        return;
    }
    LOGI("revocation: cache stale, refresh, src=%d", (int32_t)src);
    RevocationCacheRefreshIfNeeded(src);
}

static bool CacheHasSpki(const RevocationCache *cache)
{
    return cache != NULL && cache->spkiCount > 0;
}

static bool CacheHasAki(const RevocationCache *cache)
{
    return cache != NULL && cache->akiCount > 0;
}

/* Derive keys once per certificate and match both sources. A user hit wins
 * immediately (user policy has priority); otherwise the first cloud hit is
 * recorded. Derivation failures are returned so the caller can fail closed. */
static CfResult ScanCertsForRevocation(const RevocationCertView *view,
    const RevocationCache *userCache, const RevocationCache *cloudCache,
    bool needSpki, bool needAki, int32_t *userHit, int32_t *cloudHit)
{
    if (view == NULL || view->getter == NULL || (!needSpki && !needAki)) {
        return CF_SUCCESS;
    }
    for (uint32_t i = 0; i < view->count; i++) {
        X509 *x509 = view->getter(view->ctx, i);
        if (x509 == NULL) {
            continue;
        }
        RevocationCertKeys keys = { 0 };
        CfResult res = DeriveCertKeys(x509, needSpki, needAki, &keys);
        if (res != CF_SUCCESS) {
            return res;
        }
        if (MatchCertKeys(userCache, &keys)) {
            *userHit = (int32_t)i;
            return CF_SUCCESS;
        }
        if (*cloudHit < 0 && MatchCertKeys(cloudCache, &keys)) {
            *cloudHit = (int32_t)i;
        }
    }
    return CF_SUCCESS;
}

static void LogNoRevocationHit(const RevocationCache *userCache, const RevocationCache *cloudCache)
{
    if (userCache == NULL && cloudCache == NULL) {
        LOGW("revocation: both policy files missing/unavailable, treat as not revoked");
        return;
    }
    LOGD("revocation: no cert matched, pass");
}

/* Shared flow for already-parsed certificates exposed through a view: refresh
 * caches on demand, then check the user cache first and fall back to the cloud
 * cache. A policy source whose file is missing/unreadable is treated as
 * unavailable; when neither source can be checked the policy is treated as
 * empty (not revoked). Internal per-certificate processing failures (SPKI
 * encode failure, malformed AKI extension, notBefore parse failure) are
 * fail-closed. */
static CfResult CheckParsedX509s(const RevocationCertView *view, int32_t *blockedIndex)
{
    RefreshIfStale(REVOCATION_SOURCE_CLOUD);
    RefreshIfStale(REVOCATION_SOURCE_USER);

    const RevocationCache *userCache = RevocationCacheAcquireRead(REVOCATION_SOURCE_USER);
    const RevocationCache *cloudCache = RevocationCacheAcquireRead(REVOCATION_SOURCE_CLOUD);
    bool needSpki = CacheHasSpki(userCache) || CacheHasSpki(cloudCache);
    bool needAki = CacheHasAki(userCache) || CacheHasAki(cloudCache);

    int32_t userHit = -1;
    int32_t cloudHit = -1;
    CfResult res = ScanCertsForRevocation(view, userCache, cloudCache, needSpki, needAki,
        &userHit, &cloudHit);

    RevocationCacheReleaseRead(REVOCATION_SOURCE_CLOUD);
    RevocationCacheReleaseRead(REVOCATION_SOURCE_USER);

    if (res != CF_SUCCESS) {
        LOGE("revocation: derive cert keys failed, fail closed, res = %{public}d.", res);
        if (blockedIndex != NULL) {
            *blockedIndex = -1;
        }
        return res;
    }

    int32_t hit = (userHit >= 0) ? userHit : cloudHit;
    if (hit >= 0) {
        if (userHit >= 0) {
            LOGW("revocation: cert[%d] revoked by user policy", hit);
        } else {
            LOGW("revocation: cert[%d] revoked by cloud policy", hit);
        }
    } else {
        LogNoRevocationHit(userCache, cloudCache);
    }
    if (blockedIndex != NULL) {
        *blockedIndex = hit;
    }
    return (hit >= 0) ? CF_ERR_CERT_REVOKED : CF_SUCCESS;
}

CfResult RevocationCheck(const HcfX509CertificateArray *certs, int32_t *blockedIndex)
{
    if (blockedIndex != NULL) {
        *blockedIndex = -1;
    }
    if (certs == NULL || (certs->data == NULL && certs->count > 0)) {
        LOGE("revocation: invalid params, certs null or data null");
        return CF_ERR_PARAMETER_CHECK;
    }
    if (certs->count == 0) {
        LOGD("revocation: empty chain, pass");
        return CF_SUCCESS;
    }
    LOGD("revocation: check start, cert count=%u", certs->count);

    X509 **x509s = NULL;
    uint32_t certCount = 0;
    CfResult buildRes = BuildX509Array(certs, &x509s, &certCount);
    if (buildRes != CF_SUCCESS) {
        LOGE("revocation: build x509 array failed, count=%u", certs->count);
        return buildRes;
    }
    const RevocationCertView view = { .ctx = x509s, .count = certCount, .getter = ArrayCertGetter };
    CfResult result = CheckParsedX509s(&view, blockedIndex);
    FreeX509Array(x509s, certCount);
    return result;
}

CfResult RevocationCheckX509(X509 **x509s, uint32_t count, int32_t *blockedIndex)
{
    if (blockedIndex != NULL) {
        *blockedIndex = -1;
    }
    if (x509s == NULL && count > 0) {
        LOGE("revocation: invalid x509 array, x509s null");
        return CF_ERR_PARAMETER_CHECK;
    }
    if (count == 0) {
        LOGD("revocation: empty x509 array, pass");
        return CF_SUCCESS;
    }
    LOGD("revocation: check start (x509), cert count=%u", count);
    const RevocationCertView view = { .ctx = x509s, .count = count, .getter = ArrayCertGetter };
    return CheckParsedX509s(&view, blockedIndex);
}

CfResult RevocationCheckX509View(const void *ctx, uint32_t count,
    RevocationCertGetter getter, int32_t *blockedIndex)
{
    if (blockedIndex != NULL) {
        *blockedIndex = -1;
    }
    if (count == 0) {
        LOGD("revocation: empty x509 view, pass");
        return CF_SUCCESS;
    }
    if (getter == NULL) {
        LOGE("revocation: invalid x509 view, getter null");
        return CF_ERR_PARAMETER_CHECK;
    }
    LOGD("revocation: check start (view), cert count=%u", count);
    const RevocationCertView view = { .ctx = ctx, .count = count, .getter = getter };
    return CheckParsedX509s(&view, blockedIndex);
}

CfResult RevocationCheckX509Stack(STACK_OF(X509) *chain, int32_t *blockedIndex)
{
    if (blockedIndex != NULL) {
        *blockedIndex = -1;
    }
    if (chain == NULL) {
        LOGD("revocation: empty x509 stack, pass");
        return CF_SUCCESS;
    }
    int count = sk_X509_num(chain);
    if (count <= 0) {
        LOGD("revocation: empty x509 stack, pass");
        return CF_SUCCESS;
    }
    LOGD("revocation: check start (stack), cert count=%d", count);
    const RevocationCertView view = {
        .ctx = chain, .count = (uint32_t)count, .getter = StackCertGetter
    };
    return CheckParsedX509s(&view, blockedIndex);
}

void RevocationClearCache(void)
{
    RevocationCacheClearAll();
}

void RevocationNotifyUserCfgUpdate(void)
{
    RevocationCacheClearUser();
}

void RevocationNotifyCloudCfgUpdate(void)
{
    RevocationCacheClearCloud();
}
