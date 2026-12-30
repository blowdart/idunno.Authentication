using System;
using System.Reflection;
using System.Runtime.Versioning;
using idunno.Authentication.Basic;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

var targetFramework = typeof(BasicAuthenticationOptions).Assembly.GetCustomAttribute<TargetFrameworkAttribute>();
if (targetFramework?.FrameworkName != ".NETStandard,Version=v2.0")
{
    throw new InvalidOperationException($"Expected the packaged .NET Standard 2.0 handler, loaded {targetFramework?.FrameworkName}.");
}

var services = new ServiceCollection();
services.AddLogging();
services.AddAuthentication(BasicAuthenticationDefaults.AuthenticationScheme).AddBasic(options => options.Realm = "smoke");

using var provider = services.BuildServiceProvider();
using var scope = provider.CreateScope();
var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
context.Request.Scheme = "https";
await context.ChallengeAsync();

if (context.Response.StatusCode != 401 || context.Response.Headers["WWW-Authenticate"].ToString() != "Basic realm=\"smoke\"")
{
    throw new InvalidOperationException("The packaged Basic handler did not produce the expected HTTPS challenge.");
}

Console.WriteLine("Basic netstandard2.0 package smoke test passed.");
