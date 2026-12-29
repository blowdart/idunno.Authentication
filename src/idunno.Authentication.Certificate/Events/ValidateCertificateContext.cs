// Copyright (c) Barry Dorrans. All rights reserved.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System.Security.Cryptography.X509Certificates;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace idunno.Authentication.Certificate
{
    /// <summary>Provides the client certificate and principal for application validation.</summary>
    public class ValidateCertificateContext : ResultContext<CertificateAuthenticationOptions>
    {
        /// <summary>
        /// Creates a new instance of <see cref="ValidateCertificateContext"/>.
        /// </summary>
        /// <param name="context">The current HTTP context.</param>
        /// <param name="scheme">The certificate authentication scheme.</param>
        /// <param name="options">The <see cref="CertificateAuthenticationOptions"/> for the instance of
        /// <see cref="CertificateAuthenticationHandler"/> creating this instance.</param>
        public ValidateCertificateContext(
            HttpContext context,
            AuthenticationScheme scheme,
            CertificateAuthenticationOptions options)
            : base(context, scheme, options)
        {
        }

        /// <summary>
        /// The certificate to validate.
        /// </summary>
        public X509Certificate2 ClientCertificate { get; set; } = null!;
    }
}
