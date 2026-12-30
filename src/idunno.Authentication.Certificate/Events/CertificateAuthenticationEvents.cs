// Copyright (c) Barry Dorrans. All rights reserved.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using System.Threading.Tasks;

namespace idunno.Authentication.Certificate
{
    /// <summary>
    /// Events for CertificateAuthentication to allow a developer to customize certificate validation and the response to validation failures.
    /// </summary>
    public class CertificateAuthenticationEvents
    {
        /// <summary>
        /// A delegate assigned to this property will be invoked when the authentication handler encounters an exception.
        /// </summary>
        public Func<CertificateAuthenticationFailedContext, Task> OnAuthenticationFailed { get; set; } = context => Task.CompletedTask;

        /// <summary>
        /// A delegate assigned to this property will be invoked when a certificate has passed basic validation, but where custom validation may be needed.
        /// </summary>
        /// <remarks>
        /// If the delegate leaves the result unset, the handler creates a principal from the certificate.
        /// Set the principal and call <c>context.Success()</c> to provide a custom identity,
        /// or call <c>context.Fail(...)</c> to reject the certificate.
        /// </remarks>
        public Func<ValidateCertificateContext, Task> OnValidateCertificate { get; set; } = context => Task.CompletedTask;

        /// <summary>Invokes the authentication failure callback.</summary>
        /// <param name="context">The context describing the authentication failure.</param>
        /// <returns>A task representing the callback.</returns>
        public virtual Task AuthenticationFailed(CertificateAuthenticationFailedContext context) => OnAuthenticationFailed(context);

        /// <summary>Invokes the application certificate validation callback.</summary>
        /// <param name="context">The certificate validation context.</param>
        /// <returns>A task representing the callback.</returns>
        public virtual Task ValidateCertificate(ValidateCertificateContext context) => OnValidateCertificate(context);
    }
}
