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

#ifndef NAPI_CERT_UILTS_H
#define NAPI_CERT_UILTS_H

#include <cstdint>
#include <string>
#include <type_traits>

#include "cert_chain_validator.h"
#include "cf_blob.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi_cert_defines.h"
#include "x509_cert_match_parameters.h"
#include "cert_cms_generator.h"
#include "js_api_metrics.h"
#include "cf_log.h"

namespace OHOS {
namespace CertFramework {

#define NAPI_LOG_THROW(env, code, msg) \
    do { \
        LOGE(msg); \
        napi_throw(env, CertGenerateBusinessError(env, code, msg)); \
    } while (0)

constexpr size_t MAX_NAPI_ARRAY_OF_U8ARR = 1024;

inline void CertAddUint32Property(napi_env env, napi_value object, const char *name, uint32_t value)
{
    napi_value property = nullptr;
    napi_create_uint32(env, value, &property);
    napi_set_named_property(env, object, name, property);
}

CfBlob *CertGetBlobFromNapiValue(napi_env env, napi_value arg);
napi_value CertConvertBlobToNapiValue(napi_env env, CfBlob *blob);
napi_value ConvertBlobToUint8ArrNapiValue(napi_env env, CfBlob *blob);
napi_value GetProp(napi_env env, napi_value arg, const char *name);
CfBlob *CertGetBlobFromUint8ArrJSParams(napi_env env, napi_value arg);
CfBlob *CertGetBlobFromStringJSParams(napi_env env, napi_value arg);
CfBlob *CertGetBlobFromArrBoolJSParams(napi_env env, napi_value arg);
SubAltNameArray *CertGetSANArrFromArrUarrJSParams(napi_env env, napi_value arg);
CfArray *CertGetArrFromArrUarrJSParams(napi_env env, napi_value arg);
bool CertGetBlobFromBigIntJSParams(napi_env env, napi_value arg, CfBlob &outBlob);
bool CertGetSerialNumberFromBigIntJSParams(napi_env env, napi_value arg, CfBlob &outBlob);
CfBlobArray *CertGetBlobArrFromArrUarrJSParams(napi_env env, napi_value arg);
bool CertGetStringFromJSParams(napi_env env, napi_value arg, std::string &returnStr);
bool CertGetInt32FromJSParams(napi_env env, napi_value arg, int32_t &returnInt);
CfResult CertGetInt32FromJSParamsNotThrow(napi_env env, napi_value arg, int32_t &returnInt);
bool CertGetCallbackFromJSParams(napi_env env, napi_value arg, napi_ref *returnCb);
bool GetEncodingBlobFromValue(napi_env env, napi_value object, CfEncodingBlob **encodingBlob);
bool GetCertChainFromValue(napi_env env, napi_value object, HcfCertChainData **certChainData);
bool CertCheckArgsCount(napi_env env, size_t argc, size_t expectedCount, bool isSync);
AsyncType GetAsyncType(napi_env env, size_t argc, size_t maxCount, napi_value arg);
napi_value CertGetResourceName(napi_env env, const char *name);
bool GetBoolFromNapiValue(napi_env env, napi_value arg, bool &out, const char *name);
CfResult GetBoolFromNameValue(napi_env env, napi_value arg, bool *out, const char *name);
bool GetIsPemFromStringNapiValue(napi_env env, napi_value arg, bool &out, const char *name);
napi_value GenerateArrayBuffer(napi_env env, uint8_t *data, uint32_t size);
napi_value CertNapiGetNull(napi_env env);
napi_value ConvertArrayToNapiValue(napi_env env, CfArray *array);
napi_value ConvertEncodingBlobToNapiValue(napi_env env, CfEncodingBlob *encodingBlob);
napi_value CertGenerateBusinessError(napi_env env, CfResult errCode, const char *errMsg);
napi_value ConvertBlobToNapiValue(napi_env env, const CfBlob *blob);
napi_value ConvertBlobToBigIntWords(napi_env env, const CfBlob &blob);
napi_value ConvertBlobToInt64(napi_env env, const CfBlob &blob);
napi_value ConvertArrayStringToNapiValue(napi_env env, CfArray *array);
napi_value ConvertArrayStringToNapiValueAllowEmpty(napi_env env, CfArray *array);
bool ConvertBlobToEncodingBlob(const CfBlob &blob, CfEncodingBlob *encodingBlob);
bool GetPrivateKeyInfoFromValue(napi_env env, napi_value obj, PrivateKeyInfo **privateKey);
void FreePrivateKeyInfo(PrivateKeyInfo *privateKey);
bool GetCmsSignerOptionsFromValue(napi_env env, napi_value obj, HcfCmsSignerOptions **cmsSignerOptions);
bool GetCmsGeneratorOptionsFromValue(napi_env env, napi_value obj, HcfCmsGeneratorOptions **cmsGeneratorOptions);
bool GetTrustCerts(napi_env env, napi_value obj, HcfX509CertificateArray **trustCerts);
bool GetSignerCerts(napi_env env, napi_value obj, HcfX509CertificateArray **signerCerts);
bool GetContentData(napi_env env, napi_value obj, CfBlob **contentData);
void FreeCmsParserSignedDataOptions(HcfCmsParserSignedDataOptions *options);
CfResult CertGetCmsParserSignedDataOptionsFromValue(napi_env env, napi_value obj,
    HcfCmsParserSignedDataOptions **options);
CfResult CertGetCmsParserEnvelopedDataOptionsFromValue(napi_env env, napi_value obj,
    HcfCmsParserDecryptEnvelopedDataOptions **options);
void FreeCmsParserDecryptEnvelopedDataOptions(HcfCmsParserDecryptEnvelopedDataOptions *options);

template <typename FreeCtxFunc>
napi_value HandleAsyncWorkFailure(napi_env env, AsyncType asyncType, napi_value promise,
    napi_deferred deferred, FreeCtxFunc freeCtx, const char *errMsg)
{
    if (asyncType == ASYNC_TYPE_PROMISE) {
        napi_value businessError = CertGenerateBusinessError(env, CF_ERR_NAPI, errMsg);
        napi_status status = napi_reject_deferred(env, deferred, businessError);
        if (status != napi_ok) {
            LOGE("reject deferred failed! status: %{public}d", static_cast<int32_t>(status));
        }
        freeCtx();
        return promise;
    } else {
        freeCtx();
        // errMsg is a runtime variable, so NAPI_LOG_THROW cannot be used here.
        LOGE("%{public}s", errMsg);
        napi_throw(env, CertGenerateBusinessError(env, CF_ERR_NAPI, errMsg));
        return nullptr;
    }
}

/* Convenience overload that derives asyncType/promise/deferred from the context layout:
 * - contexts nesting async state in an "async" sub-object (cert_chain, cert_extension);
 * - contexts with asyncType/promise/deferred as direct members (certificate, crl, ...);
 * - promise-only contexts without asyncType (cms, distinguished_name), always rejected via deferred.
 * Contexts whose promise is not reachable from the context (cert_chain_validator) must call
 * the explicit overload above. */
template <typename T, typename = void>
struct CertCtxHasAsyncSub : std::false_type {};
template <typename T>
struct CertCtxHasAsyncSub<T, std::void_t<decltype(std::declval<T&>().async->asyncType)>> : std::true_type {};

template <typename T, typename = void>
struct CertCtxHasAsyncType : std::false_type {};
template <typename T>
struct CertCtxHasAsyncType<T, std::void_t<decltype(std::declval<T&>().asyncType)>> : std::true_type {};

template <typename T, typename FreeCtxFunc>
napi_value HandleAsyncWorkFailure(napi_env env, T *ctx, FreeCtxFunc freeCtx, const char *errMsg)
{
    AsyncType asyncType = ASYNC_TYPE_CALLBACK;
    napi_value promise = nullptr;
    napi_deferred deferred = nullptr;
    if constexpr (CertCtxHasAsyncSub<T>::value) {
        asyncType = ctx->async->asyncType;
        promise = ctx->async->promise;
        deferred = ctx->async->deferred;
    } else if constexpr (CertCtxHasAsyncType<T>::value) {
        asyncType = ctx->asyncType;
        promise = ctx->promise;
        deferred = ctx->deferred;
    } else {
        asyncType = ASYNC_TYPE_PROMISE;
        promise = ctx->promise;
        deferred = ctx->deferred;
    }
    return HandleAsyncWorkFailure(env, asyncType, promise, deferred,
        [&]() { freeCtx(env, ctx); }, errMsg);
}
}  // namespace CertFramework
}  // namespace OHOS
#endif
