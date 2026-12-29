// Copyright (c) Barry Dorrans. All rights reserved.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace idunno.Authentication.Certificate
{
    /// <summary>Provides information about an exception encountered during certificate authentication.</summary>
    public class CertificateAuthenticationFailedContext : ResultContext<CertificateAuthenticationOptions>
    {
        /// <summary>Initializes a new instance of the <see cref="CertificateAuthenticationFailedContext"/> class.</summary>
        /// <param name="context">The current HTTP context.</param>
        /// <param name="scheme">The certificate authentication scheme.</param>
        /// <param name="options">The certificate authentication options.</param>
        public CertificateAuthenticationFailedContext(
            HttpContext context,
            AuthenticationScheme scheme,
            CertificateAuthenticationOptions options)
            : base(context, scheme, options)
        {
        }

        /// <summary>Gets or sets the exception that caused authentication to fail.</summary>
        public Exception Exception { get; set; } = null!;
    }
}
