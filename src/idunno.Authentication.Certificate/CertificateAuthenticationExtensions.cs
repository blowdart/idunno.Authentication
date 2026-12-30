// Copyright (c) Barry Dorrans. All rights reserved.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using Microsoft.AspNetCore.Authentication;

using idunno.Authentication.Certificate;

namespace Microsoft.AspNetCore.Builder
{
    /// <summary>
    /// Extension methods to add Certificate authentication capabilities to an HTTP application pipeline.
    /// </summary>
    public static class CertificateAuthenticationAppBuilderExtensions
    {
        /// <summary>Adds certificate authentication with the default scheme and options.</summary>
        /// <param name="builder">The authentication builder.</param>
        /// <returns>The authentication builder.</returns>
        public static AuthenticationBuilder AddCertificate(this AuthenticationBuilder builder)
            => builder.AddCertificate(CertificateAuthenticationDefaults.AuthenticationScheme);

        /// <summary>Adds certificate authentication with the given scheme and default options.</summary>
        /// <param name="builder">The authentication builder.</param>
        /// <param name="authenticationScheme">The scheme name.</param>
        /// <returns>The authentication builder.</returns>
        public static AuthenticationBuilder AddCertificate(this AuthenticationBuilder builder, string authenticationScheme)
            => builder.AddCertificate(authenticationScheme, configureOptions: null);

        /// <summary>Adds certificate authentication with the default scheme and configures its options.</summary>
        /// <param name="builder">The authentication builder.</param>
        /// <param name="configureOptions">The action that configures the options.</param>
        /// <returns>The authentication builder.</returns>
        public static AuthenticationBuilder AddCertificate(this AuthenticationBuilder builder, Action<CertificateAuthenticationOptions>? configureOptions)
            => builder.AddCertificate(CertificateAuthenticationDefaults.AuthenticationScheme, configureOptions);

        /// <summary>Adds certificate authentication with the given scheme and options.</summary>
        /// <param name="builder">The authentication builder.</param>
        /// <param name="authenticationScheme">The scheme name.</param>
        /// <param name="configureOptions">The action that configures the options, or <see langword="null"/> to use the defaults.</param>
        /// <returns>The authentication builder.</returns>
        public static AuthenticationBuilder AddCertificate(
            this AuthenticationBuilder builder,
            string authenticationScheme,
            Action<CertificateAuthenticationOptions>? configureOptions)
        {
            if (builder == null)
            {
                throw new ArgumentNullException(nameof(builder));
            }

            return builder.AddScheme<CertificateAuthenticationOptions, CertificateAuthenticationHandler>(authenticationScheme, configureOptions);
        }
    }
}