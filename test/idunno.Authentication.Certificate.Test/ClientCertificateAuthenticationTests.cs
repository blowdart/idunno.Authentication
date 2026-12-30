// Copyright (c) Barry Dorrans. All rights reserved.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace idunno.Authentication.Certificate.Test;

public class ClientCertificateAuthenticationTests
{
    private const string ClientAuthenticationOid = "1.3.6.1.5.5.7.3.2";
    private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";
    private const string CertificateName = "Test client";
    private const string CertificateHeader = "X-ARR-ClientCert";

    [Theory]
    [InlineData(CertificateTypes.SelfSigned, ClientAuthenticationOid, true, HttpStatusCode.OK)]
    [InlineData(CertificateTypes.SelfSigned, null, true, HttpStatusCode.OK)]
    [InlineData(CertificateTypes.SelfSigned, ServerAuthenticationOid, true, HttpStatusCode.Forbidden)]
    [InlineData(CertificateTypes.SelfSigned, ServerAuthenticationOid, false, HttpStatusCode.OK)]
    [InlineData(CertificateTypes.Chained, ClientAuthenticationOid, true, HttpStatusCode.Forbidden)]
    public async Task ValidatesCertificateTypeAndPurpose(
        CertificateTypes allowedTypes, string? purpose, bool validatePurpose, HttpStatusCode expectedStatus)
    {
        using var certificate = CreateCertificate(purpose);
        using var server = StartServer(certificate, options =>
        {
            options.AllowedCertificateTypes = allowedTypes;
            options.ValidateCertificateUse = validatePurpose;
        });
        using var client = server.CreateClient();
        using var response = await client.GetAsync("https://example.test/", TestContext.Current.CancellationToken);

        Assert.Equal(expectedStatus, response.StatusCode);
        if (expectedStatus == HttpStatusCode.OK)
        {
            Assert.Equal(CertificateName, await response.Content.ReadAsStringAsync());
        }
    }

    [Theory]
    [InlineData(-4, -2, true, HttpStatusCode.Forbidden)]
    [InlineData(2, 4, true, HttpStatusCode.Forbidden)]
    [InlineData(-4, -2, false, HttpStatusCode.OK)]
    public async Task ValidatesCertificateLifetime(int startDays, int endDays, bool validateLifetime, HttpStatusCode expectedStatus)
    {
        using var certificate = CreateCertificate(startDays: startDays, endDays: endDays);
        using var server = StartServer(certificate, options =>
        {
            options.AllowedCertificateTypes = CertificateTypes.SelfSigned;
            options.ValidateValidityPeriod = validateLifetime;
        });
        using var client = server.CreateClient();
        using var response = await client.GetAsync("https://example.test/", TestContext.Current.CancellationToken);

        Assert.Equal(expectedStatus, response.StatusCode);
    }

    [Theory]
    [InlineData(false, HttpStatusCode.Forbidden)]
    [InlineData(true, HttpStatusCode.OK)]
    public async Task UsesApplicationValidationResult(bool accept, HttpStatusCode expectedStatus)
    {
        const string mappedName = "Mapped principal";
        using var certificate = CreateCertificate();
        using var server = StartServer(certificate, options =>
        {
            options.AllowedCertificateTypes = CertificateTypes.SelfSigned;
            options.Events = new CertificateAuthenticationEvents
            {
                OnValidateCertificate = context =>
                {
                    if (accept)
                    {
                        context.Principal = new ClaimsPrincipal(
                            new ClaimsIdentity([new Claim(ClaimTypes.Name, mappedName)], context.Scheme.Name));
                        context.Success();
                    }
                    else
                    {
                        context.Fail("Application rejected the certificate.");
                    }

                    return Task.CompletedTask;
                }
            };
        });
        using var client = server.CreateClient();
        using var response = await client.GetAsync("https://example.test/", TestContext.Current.CancellationToken);

        Assert.Equal(expectedStatus, response.StatusCode);
        if (accept)
        {
            Assert.Equal(mappedName, await response.Content.ReadAsStringAsync());
        }
    }

    [Theory]
    [InlineData("https://example.test/", false)]
    [InlineData("http://example.test/", true)]
    public async Task ChallengesWithoutAnHttpsClientCertificate(string address, bool provideCertificate)
    {
        using var certificate = provideCertificate ? CreateCertificate() : null;
        using var server = StartServer(certificate, options => options.AllowedCertificateTypes = CertificateTypes.SelfSigned);
        using var client = server.CreateClient();
        using var response = await client.GetAsync(address, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Theory]
    [InlineData(false, true, HttpStatusCode.Forbidden)]
    [InlineData(true, false, HttpStatusCode.Forbidden)]
    [InlineData(true, true, HttpStatusCode.OK)]
    public async Task HandlesForwardedCertificatesOnlyWhenConfigured(bool enableForwarding, bool validHeader, HttpStatusCode expectedStatus)
    {
        using var certificate = CreateCertificate();
        using var server = StartServer(null, options => options.AllowedCertificateTypes = CertificateTypes.SelfSigned, enableForwarding);
        using var client = server.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://example.test/");
        request.Headers.Add(CertificateHeader, validHeader ? Convert.ToBase64String(certificate.RawData) : "invalid");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(expectedStatus, response.StatusCode);
    }

    private static TestServer StartServer(
        X509Certificate2? certificate, Action<CertificateAuthenticationOptions> configure, bool enableForwarding = false) =>
        // ASP.NET Core 2.3 has no generic host, so the test server hosts the web host directly.
        new(new WebHostBuilder()
            .ConfigureServices(services =>
            {
                services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme).AddCertificate(configure);
                if (enableForwarding)
                {
                    services.AddCertificateHeaderForwarding(options => options.CertificateHeader = CertificateHeader);
                }
            })
            .Configure(app =>
            {
                app.Use((context, next) =>
                {
                    context.Connection.ClientCertificate = certificate;
                    return next();
                });
                if (enableForwarding)
                {
                    app.UseCertificateHeaderForwarding();
                }

                app.UseAuthentication();
                app.Run(async context =>
                {
                    if (context.User.Identity?.IsAuthenticated == true)
                    {
                        await context.Response.WriteAsync(context.User.Identity.Name ?? string.Empty, context.RequestAborted);
                    }
                    else
                    {
                        await context.ChallengeAsync();
                    }
                });
            }));

    private static X509Certificate2 CreateCertificate(string? purpose = null, int startDays = -1, int endDays = 1)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={CertificateName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (purpose is not null)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(purpose) }, critical: false));
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(startDays), now.AddDays(endDays));
        // Reload the public certificate only, as a client certificate presented to the server would be.
        return new X509Certificate2(certificate.RawData);
    }
}
