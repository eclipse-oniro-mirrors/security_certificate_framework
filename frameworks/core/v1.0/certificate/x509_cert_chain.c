/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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

#include "x509_cert_chain.h"

#include <securec.h>

#include "cf_blob.h"
#include "cf_log.h"
#include "cf_memory.h"
#include "cf_result.h"
#include "config.h"
#include "utils.h"
#include "x509_cert_chain_openssl.h"
#include "x509_cert_chain_spi.h"
#include "x509_certificate.h"

typedef CfResult (*CertChainSpiCreateByEncFunc)(const CfEncodingBlob *, HcfX509CertChainSpi **);
typedef CfResult (*CertChainSpiCreateByArrFunc)(const HcfX509CertificateArray *, HcfX509CertChainSpi **);
typedef CfResult (*CertChainSpiCreateByParamsFunc)(const HcfX509CertChainBuildParameters *, HcfX509CertChainSpi **);
typedef CfResult (*CreateTrustAnchorWithKeyStoreFunc)(const CfBlob *, const CfBlob *, HcfX509TrustAnchorArray **);

typedef struct {
    HcfCertChain base;
    HcfX509CertChainSpi *spiObj;
} CertChainImpl;

typedef struct {
    HcfX509CertChainBuildResult base;
} CertChainBuildResultImpl;

typedef struct {
    CertChainSpiCreateByEncFunc createByEncFunc;
    CertChainSpiCreateByArrFunc createByArrFunc;
    CertChainSpiCreateByParamsFunc createByParamsFunc;
    CreateTrustAnchorWithKeyStoreFunc createTrustAnchorFunc;
} HcfCertChainFuncSet;

typedef struct {
    char *certType;
    HcfCertChainFuncSet funcSet;
} HcfCertChainAbility;

static const HcfCertChainAbility X509_CERT_CHAIN_ABILITY_SET[] = { { "X509",
    { HcfX509CertChainByEncSpiCreate, HcfX509CertChainByArrSpiCreate, HcfX509CertChainByParamsSpiCreate,
        HcfX509CreateTrustAnchorWithKeyStoreFunc } } };

static const HcfCertChainFuncSet *FindAbility(const char *certType)
{
    if (certType == NULL) {
        LOGE("CertType is null!");
        return NULL;
    }
    for (uint32_t i = 0; i < sizeof(X509_CERT_CHAIN_ABILITY_SET) / sizeof(HcfCertChainAbility); i++) {
        if (strcmp(X509_CERT_CHAIN_ABILITY_SET[i].certType, certType) == 0) {
            return &(X509_CERT_CHAIN_ABILITY_SET[i].funcSet);
        }
    }
    LOGE("Cert not support! [cert]: %{public}s", certType);
    return NULL;
}

static const char *GetCertChainClass(void)
{
    return "HcfCertChain";
}

static void DestroyCertChain(CfObjectBase *self)
{
    if (self == NULL) {
        LOGE("Invalid input parameter.");
        return;
    }
    if (!CfIsClassMatch(self, GetCertChainClass())) {
        LOGE("Class is not match.");
        return;
    }
    CertChainImpl *impl = (CertChainImpl *)self;
    CfObjDestroy(impl->spiObj);
    impl->spiObj = NULL;
    CfFree(impl);
}

static const char *GetCertChainBuildResultClass(void)
{
    return "HcfX509CertChainBuildResult";
}

/*
 * The build result only owns the container itself. certChain and validateResult are owned by
 * the caller (or the corresponding JS wrapper) and must be released separately.
 */
static void DestroyCertChainBuildResult(CfObjectBase *self)
{
    if (self == NULL) {
        LOGE("Invalid input parameter.");
        return;
    }
    if (!CfIsClassMatch(self, GetCertChainBuildResultClass())) {
        LOGE("Class is not match.");
        return;
    }
    CfFree((CertChainBuildResultImpl *)self);
}

static CfResult GetCertList(HcfCertChain *self, HcfX509CertificateArray *out)
{
    if ((self == NULL) || (out == NULL)) {
        LOGE("Invalid input parameter.");
        return CF_INVALID_PARAMS;
    }
    if (!CfIsClassMatch((CfObjectBase *)self, GetCertChainClass())) {
        LOGE("Class is not match.");
        return CF_INVALID_PARAMS;
    }

    return ((CertChainImpl *)self)->spiObj->engineGetCertList(((CertChainImpl *)self)->spiObj, out);
}

static CfResult ToString(HcfCertChain *self, CfBlob *out)
{
    if ((self == NULL) || (out == NULL)) {
        LOGE("Invalid input parameter.");
        return CF_INVALID_PARAMS;
    }
    if (!CfIsClassMatch((CfObjectBase *)self, GetCertChainClass())) {
        LOGE("Class is not match.");
        return CF_INVALID_PARAMS;
    }

    return ((CertChainImpl *)self)->spiObj->engineToString(((CertChainImpl *)self)->spiObj, out);
}

static CfResult HashCode(HcfCertChain *self, CfBlob *out)
{
    if ((self == NULL) || (out == NULL)) {
        LOGE("Invalid input parameter.");
        return CF_INVALID_PARAMS;
    }
    if (!CfIsClassMatch((CfObjectBase *)self, GetCertChainClass())) {
        LOGE("Class is not match.");
        return CF_INVALID_PARAMS;
    }

    return ((CertChainImpl *)self)->spiObj->engineHashCode(((CertChainImpl *)self)->spiObj, out);
}

static CfResult Validate(
    HcfCertChain *self, const HcfX509CertChainValidateParams *params, HcfX509CertChainValidateResult *result)
{
    if ((self == NULL) || (params == NULL) || (result == NULL)) {
        LOGE("Invalid input parameter.");
        return CF_INVALID_PARAMS;
    }
    if (!CfIsClassMatch((CfObjectBase *)self, GetCertChainClass())) {
        LOGE("Class is not match.");
        return CF_INVALID_PARAMS;
    }

    return ((CertChainImpl *)self)->spiObj->engineValidate(((CertChainImpl *)self)->spiObj, params, result);
}

CfResult HcfCertChainCreate(
    const CfEncodingBlob *inStream, const HcfX509CertificateArray *inCerts, HcfCertChain **returnObj)
{
    if ((inStream == NULL && inCerts == NULL) || (inStream != NULL && inCerts != NULL) || returnObj == NULL) {
        LOGE("invalid param!");
        return CF_INVALID_PARAMS;
    }

    const HcfCertChainFuncSet *func = FindAbility("X509");
    if (func == NULL) {
        LOGE("Func is null!");
        return CF_NOT_SUPPORT;
    }

    HcfX509CertChainSpi *spiObj = NULL;
    CfResult res = CF_SUCCESS;
    if (inStream != NULL) {
        res = func->createByEncFunc(inStream, &spiObj);
    } else {
        res = func->createByArrFunc(inCerts, &spiObj);
    }
    if (res != CF_SUCCESS) {
        LOGE("Failed to create certChain spi object!");
        return res;
    }
    CertChainImpl *impl = (CertChainImpl *)CfMalloc(sizeof(CertChainImpl), 0);
    if (impl == NULL) {
        LOGE("Failed to allocate return memory!");
        CfObjDestroy(spiObj);
        spiObj = NULL;
        return CF_ERR_MALLOC;
    }
    impl->base.base.destroy = DestroyCertChain;
    impl->base.base.getClass = GetCertChainClass;
    impl->base.getCertList = GetCertList;
    impl->base.validate = Validate;
    impl->base.toString = ToString;
    impl->base.hashCode = HashCode;
    impl->spiObj = spiObj;

    *returnObj = (HcfCertChain *)impl;
    return CF_SUCCESS;
}

CfResult HcfCertChainBuildResultCreate(
    const HcfX509CertChainBuildParameters *inParams, HcfX509CertChainBuildResult **returnObj)
{
    if (inParams == NULL || returnObj == NULL) {
        LOGE("Invalid param!");
        return CF_INVALID_PARAMS;
    }

    const HcfCertChainFuncSet *func = FindAbility("X509");
    if ((func == NULL) || (func->createByParamsFunc == NULL)) {
        LOGE("Func is null!");
        return CF_NOT_SUPPORT;
    }
    HcfX509CertChainSpi *spiObj = NULL;
    CfResult res = CF_SUCCESS;
    res = func->createByParamsFunc(inParams, &spiObj);
    if (res != CF_SUCCESS) {
        LOGE("Failed to create certChainBuildResult spi object!");
        return res;
    }

    CertChainBuildResultImpl *impl = (CertChainBuildResultImpl *)CfMalloc(sizeof(CertChainBuildResultImpl), 0);
    if (impl == NULL) {
        LOGE("Failed to allocate CertChainBuildResultImpl return memory!");
        CfObjDestroy(spiObj);
        spiObj = NULL;
        return CF_ERR_MALLOC;
    }

    CertChainImpl *implCertChain = (CertChainImpl *)CfMalloc(sizeof(CertChainImpl), 0);
    if (implCertChain == NULL) {
        LOGE("Failed to allocate CertChainImpl return memory!");
        CfObjDestroy(spiObj);
        spiObj = NULL;
        CfFree(impl);
        impl = NULL;
        return CF_ERR_MALLOC;
    }

    implCertChain->base.base.destroy = DestroyCertChain;
    implCertChain->base.base.getClass = GetCertChainClass;
    implCertChain->base.getCertList = GetCertList;
    implCertChain->base.validate = Validate;
    implCertChain->base.toString = ToString;
    implCertChain->base.hashCode = HashCode;
    implCertChain->spiObj = spiObj;
    impl->base.base.destroy = DestroyCertChainBuildResult;
    impl->base.base.getClass = GetCertChainBuildResultClass;
    impl->base.certChain = (HcfCertChain *)implCertChain;

    *returnObj = (HcfX509CertChainBuildResult *)impl;
    return CF_SUCCESS;
}

CfResult HcfCreateTrustAnchorWithKeyStore(
    const CfBlob *keyStore, const CfBlob *pwd, HcfX509TrustAnchorArray **trustAnchorArray)
{
    if (keyStore == NULL || keyStore->data == NULL || keyStore->size == 0
        || pwd == NULL || pwd->data == NULL || pwd->size == 0 || trustAnchorArray == NULL) {
        LOGE("invalid param!");
        return CF_INVALID_PARAMS;
    }

    const HcfCertChainFuncSet *func = FindAbility("X509");
    if (func == NULL) {
        LOGE("Func is null!");
        return CF_NOT_SUPPORT;
    }

    return func->createTrustAnchorFunc(keyStore, pwd, trustAnchorArray);
}

CfResult HcfParsePKCS12(const CfBlob *keyStore, const HcfParsePKCS12Conf *conf, HcfX509P12Collection **p12Collection)
{
    if (keyStore == NULL || keyStore->data == NULL || keyStore->size == 0
        || conf == NULL || conf->pwd == NULL || p12Collection == NULL) {
        LOGE("invalid param!");
        return CF_INVALID_PARAMS;
    }

    return HcfX509ParsePKCS12Func(keyStore, conf, p12Collection);
}

CfResult HcfCreatePkcs12(HcfX509P12Collection *p12Collection, HcfPkcs12CreatingConfig *conf, CfBlob *blob)
{
    if (p12Collection == NULL || conf == NULL || conf->pwd == NULL || blob == NULL) {
        LOGE("invalid param!");
        return CF_ERR_PARAMETER_CHECK;
    }

    return HcfCreatePkcs12Func(p12Collection, conf, blob);
}

