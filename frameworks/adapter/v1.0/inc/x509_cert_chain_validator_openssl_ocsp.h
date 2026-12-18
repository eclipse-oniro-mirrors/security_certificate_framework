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

#ifndef CF_X509_CERT_CHAIN_VALIDATOR_OPENSSL_OCSP_H
#define CF_X509_CERT_CHAIN_VALIDATOR_OPENSSL_OCSP_H

#include "x509_cert_chain_validator_openssl_private.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Get issuer cert from X509_STORE for the given cert. */
CfResult GetIssuerFromStore(X509 *cert, X509_STORE *store, X509 **issuer, CertVerifyResultInner *result);

/* Check single cert revocation status by OCSP (local responses, cache, online). */
CfResult CheckSingleCertByOcsp(X509 *cert, const HcfX509CertValidatorParams *params,
    HcfX509CertValidatorOpenSSLParams *opensslParams, CertVerifyResultInner *result);

#ifdef __cplusplus
}
#endif

#endif // CF_X509_CERT_CHAIN_VALIDATOR_OPENSSL_OCSP_H
