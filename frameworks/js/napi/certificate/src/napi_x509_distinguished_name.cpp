/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "napi_x509_distinguished_name.h"

#include "cf_log.h"
#include "cf_memory.h"
#include "cf_object_base.h"
#include "cf_result.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi_cert_defines.h"
#include "napi_cert_utils.h"
#include "utils.h"

namespace OHOS {
namespace CertFramework {
thread_local napi_ref NapiX509DistinguishedName::classRef_ = nullptr;

struct CfCtx {
    napi_value promise = nullptr;
    napi_deferred deferred = nullptr;
    napi_async_work asyncWork = nullptr;
    napi_ref cfRef = nullptr;

    CfBlob *inPara = nullptr;
    bool paraIsString = true;
    HcfX509DistinguishedName *x509Name = nullptr;
    NapiX509DistinguishedName *nameClass = nullptr;
    CfResult errCode = CF_SUCCESS;
    const char *errMsg = nullptr;
};

NapiX509DistinguishedName::NapiX509DistinguishedName(HcfX509DistinguishedName *x509Name_)
{
    this->x509Name_ = x509Name_;
}

NapiX509DistinguishedName::~NapiX509DistinguishedName()
{
    if (this->x509Name_ == this->x509NameUtf8_) {
        this->x509NameUtf8_ = nullptr;
    }
    CfObjDestroy(this->x509Name_);
    this->x509Name_ = nullptr;
    CfObjDestroy(this->x509NameUtf8_);
    this->x509NameUtf8_ = nullptr;
}

static void FreeCryptoFwkCtx(napi_env env, CfCtx *context)
{
    if (context == nullptr) {
        return;
    }

    if (context->asyncWork != nullptr) {
        napi_delete_async_work(env, context->asyncWork);
        context->asyncWork = nullptr;
    }

    if (context->cfRef != nullptr) {
        napi_delete_reference(env, context->cfRef);
        context->cfRef = nullptr;
    }

    if (context->inPara != nullptr) {
        CfBlobFree(&(context->inPara));
    }

    CfFree(context);
}

static void ReturnPromiseResult(napi_env env, CfCtx *context, napi_value result)
{
    if (context->errCode == CF_SUCCESS) {
        napi_resolve_deferred(env, context->deferred, result);
    } else {
        napi_reject_deferred(env, context->deferred,
            CertGenerateBusinessError(env, context->errCode, context->errMsg));
    }
}

void NapiX509DistinguishedName::CreateDistinguishedNameExecute(napi_env env, void *data)
{
    HistogramScopeGuard guard(API_CREATE_X500_DISTINGUISHED_NAME);
    CfCtx *context = static_cast<CfCtx *>(data);
    context->errCode = HcfX509DistinguishedNameCreate(context->inPara, context->paraIsString, &context->x509Name);
    if (context->errCode != CF_SUCCESS) {
        context->errMsg = "create x509DistinguishedName failed";
        guard.SetErrorCode(context->errCode);
    }
}

void NapiX509DistinguishedName::CreateDistinguishedNameComplete(napi_env env, napi_status status, void *data)
{
    CfCtx *context = static_cast<CfCtx *>(data);
    if (context->errCode != CF_SUCCESS) {
        LOGE("call create x509DistinguisehdName failed!");
        ReturnPromiseResult(env, context, nullptr);
        FreeCryptoFwkCtx(env, context);
        return;
    }
    napi_value instance = CreateX509DistinguishedName(env);
    NapiX509DistinguishedName *x509NameClass = new (std::nothrow) NapiX509DistinguishedName(context->x509Name);
    if (x509NameClass == nullptr) {
        context->errCode = CF_ERR_MALLOC;
        context->errMsg = "Failed to create x509DistinguisehdName class";
        LOGE("Failed to create x509DistinguisehdName class");
        ReturnPromiseResult(env, context, nullptr);
        CfObjDestroy(context->x509Name);
        context->x509Name = nullptr;
        FreeCryptoFwkCtx(env, context);
        return;
    }
    x509NameClass->SetX509DistinguishedNameUtf8(context->x509Name);
    status = napi_wrap(
        env, instance, x509NameClass,
        [](napi_env env, void *data, void *hint) {
            NapiX509DistinguishedName *nameClass = static_cast<NapiX509DistinguishedName *>(data);
            delete nameClass;
            return;
        },
        nullptr, nullptr);
    if (status != napi_ok) {
        context->errCode = CF_ERR_NAPI;
        context->errMsg = "failed to wrap obj!";
        LOGE("failed to wrap obj!");
        delete x509NameClass;
        ReturnPromiseResult(env, context, nullptr);
        FreeCryptoFwkCtx(env, context);
        return;
    }
    ReturnPromiseResult(env, context, instance);
    FreeCryptoFwkCtx(env, context);
}

napi_value NapiX509DistinguishedName::GetEncoded(napi_env env, napi_callback_info info)
{
    HcfX509DistinguishedName *x509Name = GetX509DistinguishedName();
    CfEncodingBlob blob = {nullptr, 0, CF_FORMAT_DER};
    CfResult ret = x509Name->getEncode(x509Name, &blob);
    if (ret != CF_SUCCESS) {
        NAPI_LOG_THROW(env, ret, "Distinguished Name get encoded failed");
        return nullptr;
    }
    napi_value result = ConvertEncodingBlobToNapiValue(env, &blob);
    CfEncodingBlobDataFree(&blob);
    return result;
}

napi_value NapiX509DistinguishedName::GetName(napi_env env, napi_callback_info info)
{
    size_t argc = ARGS_SIZE_ONE;
    napi_value argv[ARGS_SIZE_ONE] = { nullptr };
    napi_value thisVar = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &thisVar, nullptr);
    if (!CertCheckArgsCount(env, argc, ARGS_SIZE_ONE, false)) {
        NAPI_LOG_THROW(env, CF_INVALID_PARAMS, "CertCheckArgsCount failed");
        return nullptr;
    }
    HcfX509DistinguishedName *x509Name = GetX509DistinguishedName();
    if (argc == PARAM0) {
        CfBlob blob = { 0, nullptr };
        CfResult ret = x509Name->getName(x509Name, NULL, &blob, NULL);
        if (ret != CF_SUCCESS) {
            NAPI_LOG_THROW(env, ret, "Distinguished Name get name failed");
            return nullptr;
        }

        napi_value result = nullptr;
        napi_create_string_utf8(env, reinterpret_cast<char *>(blob.data), blob.size, &result);
        CfBlobDataFree(&blob);
        return result;
    } else if (argc == ARGS_SIZE_ONE) {
        CfBlob *inPara = CertGetBlobFromStringJSParams(env, argv[PARAM0]);
        if (inPara != nullptr) {
            CfArray outArr = { nullptr, CF_FORMAT_DER, 0 };
            CfResult ret = x509Name->getName(x509Name, inPara, NULL, &outArr);
            if (ret != CF_SUCCESS) {
                CfBlobFree(&inPara);
                NAPI_LOG_THROW(env, ret, "Distinguished Name get name failed");
                return nullptr;
            }

            napi_value result = ConvertArrayStringToNapiValue(env, &outArr);
            CfBlobFree(&inPara);
            CfArrayDataClearAndFree(&outArr);
            return result;
        }
    }
    return nullptr;
}

napi_value NapiX509DistinguishedName::GetNameEx(napi_env env, napi_callback_info info, CfEncodingType encodingType)
{
    HcfX509DistinguishedName *x509Name = GetX509DistinguishedNameUtf8();
    CfBlob blob = { 0, nullptr };
    CfResult ret = x509Name->getNameEx(x509Name, encodingType, &blob);
    if (ret != CF_SUCCESS) {
        NAPI_LOG_THROW(env, ret, "Distinguished Name get utf8 name failed");
        return nullptr;
    }

    napi_value result = nullptr;
    napi_create_string_utf8(env, reinterpret_cast<char *>(blob.data), blob.size, &result);
    CfBlobDataFree(&blob);
    return result;
}

napi_value NapiX509DistinguishedName::GetNameUtf8(napi_env env, napi_callback_info info, CfEncodingType encodingType)
{
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = { nullptr };
    napi_value thisVar = nullptr;
    if (napi_get_cb_info(env, info, &argc, argv, &thisVar, nullptr) != napi_ok) {
        NAPI_LOG_THROW(env, CF_ERR_NAPI, "Get cb info failed!");
        return nullptr;
    }
    HcfX509DistinguishedName *x509Name = GetX509DistinguishedNameUtf8();
    CfBlob *inPara = CertGetBlobFromStringJSParams(env, argv[PARAM0]);
    if (inPara != nullptr) {
        CfArray outArr = { nullptr, CF_FORMAT_DER, 0 };
        CfResult ret = x509Name->getNameUtf8(x509Name, inPara, encodingType, &outArr);
        if (ret != CF_SUCCESS) {
            CfBlobFree(&inPara);
            NAPI_LOG_THROW(env, ret, "Distinguished Name get name utf8 failed");
            return nullptr;
        }

        napi_value result = ConvertArrayStringToNapiValueAllowEmpty(env, &outArr);
        CfBlobFree(&inPara);
        CfArrayDataClearAndFree(&outArr);
        return result;
    }
    return nullptr;
}

static napi_value NapiGetEncoded(napi_env env, napi_callback_info info)
{
    napi_value thisVar = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &thisVar, nullptr);
    NapiX509DistinguishedName *x509Name = nullptr;
    napi_unwrap(env, thisVar, reinterpret_cast<void **>(&x509Name));
    if (x509Name == nullptr) {
        LOGE("x509Name is nullptr!");
        return nullptr;
    }
    return x509Name->GetEncoded(env, info);
}

static napi_value NapiGetName(napi_env env, napi_callback_info info)
{
    size_t argc = ARGS_SIZE_TWO;
    napi_value thisVar = nullptr;
    napi_value argv[ARGS_SIZE_TWO] = { nullptr };
    napi_get_cb_info(env, info, &argc, argv, &thisVar, nullptr);
    if (argc != 0 && argc != ARGS_SIZE_ONE && argc != ARGS_SIZE_TWO) {
        NAPI_LOG_THROW(env, CF_INVALID_PARAMS, "wrong argument num!");
        return nullptr;
    }

    NapiX509DistinguishedName *x509Name = nullptr;
    napi_unwrap(env, thisVar, reinterpret_cast<void **>(&x509Name));
    if (x509Name == nullptr) {
        NAPI_LOG_THROW(env, CF_ERR_NAPI, "x509Cert is nullptr!");
        return nullptr;
    }
    napi_valuetype valueType0 = napi_undefined;
    if (argc == ARGS_SIZE_ONE) {
        napi_typeof(env, argv[PARAM0], &valueType0);
        if (valueType0 == napi_number) {
            CfEncodingType encodingType;
            if (napi_get_value_uint32(env, argv[PARAM0], reinterpret_cast<uint32_t *>(&encodingType)) != napi_ok) {
                NAPI_LOG_THROW(env, CF_ERR_NAPI, "napi_get_value_uint32 failed!");
                return nullptr;
            }
            return x509Name->GetNameEx(env, info, encodingType);
        } else {
            return x509Name->GetName(env, info);
        }
    } else if (argc == ARGS_SIZE_TWO) {
        napi_valuetype valueType1 = napi_undefined;
        napi_typeof(env, argv[PARAM0], &valueType0);
        napi_typeof(env, argv[PARAM1], &valueType1);
        if (valueType0 != napi_string || valueType1 != napi_number) {
            NAPI_LOG_THROW(env, CF_INVALID_PARAMS, "wrong argument type!");
            return nullptr;
        }
        CfEncodingType encodingType;
        if (napi_get_value_uint32(env, argv[PARAM1], reinterpret_cast<uint32_t *>(&encodingType)) != napi_ok) {
            NAPI_LOG_THROW(env, CF_ERR_NAPI, "napi_get_value_uint32 failed!");
            return nullptr;
        }
        return x509Name->GetNameUtf8(env, info, encodingType);
    }
    return x509Name->GetName(env, info);
}

static napi_value X509DistinguishedNameConstructor(napi_env env, napi_callback_info info)
{
    napi_value thisVar = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &thisVar, nullptr);
    return thisVar;
}

static napi_value CreateDistinguishedNameAsyncWork(napi_env env, CfCtx *context, HistogramScopeGuard &guard)
{
    napi_status ret = napi_create_async_work(env, nullptr, CertGetResourceName(env, "createX500DistinguishedName"),
        NapiX509DistinguishedName::CreateDistinguishedNameExecute,
        NapiX509DistinguishedName::CreateDistinguishedNameComplete,
        static_cast<void *>(context),
        &context->asyncWork);
    if (ret != napi_ok) {
        guard.SetErrorCode(CF_ERR_NAPI);
        return HandleAsyncWorkFailure(env, context, FreeCryptoFwkCtx, "create async work failed!");
    }
    ret = napi_queue_async_work(env, context->asyncWork);
    if (ret != napi_ok) {
        guard.SetErrorCode(CF_ERR_NAPI);
        return HandleAsyncWorkFailure(env, context, FreeCryptoFwkCtx, "queue async work failed!");
    }
    guard.DisableScopeGuard();
    return context->promise;
}

napi_value NapiX509DistinguishedName::NapiCreateX509DistinguishedName(napi_env env, napi_callback_info info)
{
    HistogramScopeGuard guard(API_CREATE_X500_DISTINGUISHED_NAME);
    size_t argc = ARGS_SIZE_ONE;
    napi_value argv[ARGS_SIZE_ONE] = { nullptr };
    napi_value thisVar = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &thisVar, nullptr);
    if (!CertCheckArgsCount(env, argc, ARGS_SIZE_ONE, false)) {
        guard.SetErrorCode(CF_INVALID_PARAMS);
        NAPI_LOG_THROW(env, CF_INVALID_PARAMS, "CertCheckArgsCount failed");
        return nullptr;
    }

    CfCtx *context = static_cast<CfCtx *>(CfMalloc(sizeof(CfCtx), 0));
    if (context == nullptr) {
        guard.SetErrorCode(CF_ERR_MALLOC);
        NAPI_LOG_THROW(env, CF_ERR_MALLOC, "CfMalloc failed");
        return nullptr;
    }

    if (napi_create_promise(env, &context->deferred, &context->promise) != napi_ok) {
        guard.SetErrorCode(CF_ERR_NAPI);
        NAPI_LOG_THROW(env, CF_ERR_NAPI, "create promise failed!");
        FreeCryptoFwkCtx(env, context);
        return nullptr;
    }

    napi_valuetype valueType = napi_undefined;
    napi_typeof(env, argv[PARAM0], &valueType);
    if (valueType != napi_string) {
        context->inPara = CertGetBlobFromUint8ArrJSParams(env, argv[PARAM0]);
        context->paraIsString = false;
    } else {
        context->inPara = CertGetBlobFromStringJSParams(env, argv[PARAM0]);
        context->paraIsString = true;
    }

    if (napi_create_reference(env, thisVar, 1, &context->cfRef) != napi_ok) {
        FreeCryptoFwkCtx(env, context);
        guard.SetErrorCode(CF_INVALID_PARAMS);
        NAPI_LOG_THROW(env, CF_INVALID_PARAMS, "Create reference failed");
        return nullptr;
    }

    return CreateDistinguishedNameAsyncWork(env, context, guard);
}

void NapiX509DistinguishedName::DefineX509DistinguishedNameJSClass(napi_env env, napi_value exports)
{
    napi_property_descriptor desc[] = {
        DECLARE_NAPI_FUNCTION("createX500DistinguishedName", NapiCreateX509DistinguishedName),
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);

    napi_property_descriptor x509NameDesc[] = {
        DECLARE_NAPI_FUNCTION("getEncoded", NapiGetEncoded),
        DECLARE_NAPI_FUNCTION("getName", NapiGetName),
    };
    napi_value constructor = nullptr;
    napi_define_class(env, "X500DistinguishedName", NAPI_AUTO_LENGTH, X509DistinguishedNameConstructor, nullptr,
        sizeof(x509NameDesc) / sizeof(x509NameDesc[0]), x509NameDesc, &constructor);
    napi_create_reference(env, constructor, 1, &classRef_);
}

napi_value NapiX509DistinguishedName::CreateX509DistinguishedName(napi_env env)
{
    napi_value constructor = nullptr;
    napi_value instance = nullptr;
    napi_get_reference_value(env, classRef_, &constructor);
    napi_new_instance(env, constructor, 0, nullptr, &instance);
    return instance;
}

napi_value ConstructX509DistinguishedName(HcfX509DistinguishedName *x509Name,
    HcfX509DistinguishedName *x509NameUtf8, napi_env env)
{
    napi_value instance = NapiX509DistinguishedName::CreateX509DistinguishedName(env);
    NapiX509DistinguishedName *x509NameClass = new (std::nothrow) NapiX509DistinguishedName(x509Name);
    if (x509NameClass == nullptr) {
        LOGE("Failed to create a NapiX509DistinguishedName class");
        if (x509Name == x509NameUtf8) {
            x509NameUtf8 = nullptr;
        }
        CfObjDestroy(x509Name);
        x509Name = nullptr;
        CfObjDestroy(x509NameUtf8);
        x509NameUtf8 = nullptr;
        NAPI_LOG_THROW(env, CF_ERR_MALLOC, "NapiX509DistinguishedName new failed");
        return nullptr;
    }
    x509NameClass->SetX509DistinguishedNameUtf8(x509NameUtf8);
    napi_status status = napi_wrap(
        env, instance, x509NameClass,
        [](napi_env env, void *data, void *hint) {
            NapiX509DistinguishedName *nameClass = static_cast<NapiX509DistinguishedName *>(data);
            delete nameClass;
            return;
        }, nullptr, nullptr);
    if (status != napi_ok) {
        NAPI_LOG_THROW(env, CF_ERR_NAPI, "failed to wrap obj!");
        delete x509NameClass;
        return nullptr;
    }
    return instance;
}
} // namespace CertFramework
} // namespace OHOS
