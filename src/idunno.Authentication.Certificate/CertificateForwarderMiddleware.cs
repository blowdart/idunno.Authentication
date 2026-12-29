// Copyright (c) Barry Dorrans. All rights reserved.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using System.Security.Cryptography;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace idunno.Authentication.Certificate
{

    /// <summary>Sets the request's client certificate from a header provided by a trusted proxy.</summary>
    public class CertificateForwarderMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly CertificateForwarderOptions _options;
        private readonly ILogger _logger;

        /// <summary>Initializes a new instance of the certificate forwarding middleware.</summary>
        /// <param name="next">The next middleware in the request pipeline.</param>
        /// <param name="loggerFactory">The factory used to create the middleware logger.</param>
        /// <param name="options">The certificate forwarding options.</param>
        public CertificateForwarderMiddleware(
                RequestDelegate next,
                ILoggerFactory loggerFactory,
                IOptions<CertificateForwarderOptions> options)
        {
            _next = next ?? throw new ArgumentNullException(nameof(next));

            if (loggerFactory == null)
            {
                throw new ArgumentNullException(nameof(loggerFactory));
            }

            if (options == null)
            {
                throw new ArgumentNullException(nameof(options));
            }

            _options = options.Value;
            _logger = loggerFactory.CreateLogger<CertificateForwarderMiddleware>();
        }

        /// <summary>Reads the forwarded certificate if a TLS client certificate is not already set.</summary>
        /// <param name="httpContext">The current HTTP context.</param>
        /// <returns>A task that completes when the request pipeline completes.</returns>
        public async Task Invoke(HttpContext httpContext)
        {
            if (httpContext == null)
            {
                throw new ArgumentNullException(nameof(httpContext));
            }

            if (!string.IsNullOrWhiteSpace(_options.CertificateHeader))
            {
                var clientCertificate = await httpContext.Connection.GetClientCertificateAsync();

                if (clientCertificate == null)
                {
                    // Check for forwarding header
                    string? certificateHeader = httpContext.Request.Headers[_options.CertificateHeader];
                    if (certificateHeader is { Length: > 0 })
                    {
                        try
                        {
                            httpContext.Connection.ClientCertificate = _options.HeaderConverter(certificateHeader);
                        }
                        catch (Exception exception) when (exception is FormatException or CryptographicException)
                        {
                            _logger.LogError(exception, "Could not read certificate from header.");
                        }
                    }
                }
            }

            await _next(httpContext);
        }
    }
}
