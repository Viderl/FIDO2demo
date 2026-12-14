using Fido2NetLib;
using Microsoft.AspNetCore.Authentication.Cookies;

var builder = WebApplication.CreateBuilder(args);
var origin = builder.Configuration["Fido2:Origin"] ?? "http://localhost:5082";
var rpId = builder.Configuration["Fido2:RpId"] ?? "localhost";

builder.Services.AddControllers();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Events.OnRedirectToLogin = context =>
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Task.CompletedTask;
    };
});
builder.Services.AddAuthorization();
builder.Services.AddSingleton<IFido2>(new Fido2(new Fido2Configuration
{
    RPID = rpId,
    RPName = "FIDO2 POC",
    Origins = new HashSet<string> { origin }
}));
builder.Services.AddSingleton<CredentialStore>();

var app = builder.Build();
app.Services.GetRequiredService<CredentialStore>().Initialize();
app.Use(async (context, next) =>
{
    if (HttpMethods.IsPost(context.Request.Method) &&
        !string.Equals(context.Request.Headers.Origin.ToString(), origin, StringComparison.Ordinal))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }
    await next();
});
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
