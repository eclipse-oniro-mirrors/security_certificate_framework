/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#ifndef CF_X509_CERT_CHAIN_VALIDATOR_OPENSSL_VERIFY_H
#define CF_X509_CERT_CHAIN_VALIDATOR_OPENSSL_VERIFY_H

#include "x509_cert_chain_validator_openssl_private.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Check certificate extensions (keyUsage/hostname/email/ip/eku) against validator params. */
CfResult CheckCertValidatorExtensions(X509 *x509, const HcfX509CertValidatorParams *params,
    const HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result);

/* Parse all OpenSSL params (cert, store, untrusted stack, date, revocation flags, ignoreErrs). */
CfResult ParseOpenSSLParams(const HcfX509Certificate *x509Cert, const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result);

/* Free OpenSSL params resources owned by the params struct. */
void FreeOpenSSLParams(HcfX509CertValidatorOpenSSLParams *opensslParams);

/* Build and verify cert chain, including intermediate CA download retry loop. */
CfResult BuildAndVerifyCertChain(HcfX509CertValidatorOpenSSLParams *opensslParams,
    const HcfX509CertValidatorParams *params, CertVerifyResultInner *result);

/* Set app data (ignoreErrs/userId/result) into X509_STORE_CTX. */
CfResult SetAppdata(X509_STORE_CTX *verifyCtx, const HcfX509CertValidatorOpenSSLParams *opensslParams,
    const HcfX509CertValidatorParams *params, CertVerifyResultInner *result);

/* Verify callback for X509_STORE_CTX, handles userId and ignoreErrs. */
int VerifyCallback(int ret, X509_STORE_CTX *verifyCtx);

#ifdef __cplusplus
}
#endif

#endif // CF_X509_CERT_CHAIN_VALIDATOR_OPENSSL_VERIFY_H
