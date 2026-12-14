using System.Security.Claims;
using System.Security.Cryptography;
using Fido2NetLib;
using Fido2NetLib.Exceptions;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;

namespace Fido2Poc.Controllers;

[ApiController]
[Route("api/passkey")]
public class PasskeyController(IFido2 fido2, CredentialStore store, ILogger<PasskeyController> logger) : ControllerBase
{
    public record UsernameRequest(string Username);
    public record RegistrationRequest(string CeremonyId, AuthenticatorAttestationRawResponse Credential);
    public record LoginRequest(string CeremonyId, AuthenticatorAssertionRawResponse Credential);

    /// <summary>
    /// 註冊第 1 階段：產生建立通行金鑰所需的 WebAuthn 選項與挑戰。
    /// </summary>
    /// <remarks>
    /// 前端以 JSON 傳入 {"username":"帳號"}。成功後取得 ceremonyId 與 options；
    /// 將 options 中的二進位欄位解碼後，交給 navigator.credentials.create 使用。
    /// 挑戰儲存於伺服器，五分鐘內有效；帳號已存在時回傳 409。
    /// </remarks>
    [HttpPost("register/options")]
    public IActionResult RegisterOptions(UsernameRequest request)
    {
        var username = request.Username?.Trim();
        if (string.IsNullOrEmpty(username) || username.Length > 64)
            return BadRequest(new { message = "帳號長度須為 1 至 64 個字元。" });
        if (store.Find("username", username) is not null)
            return Conflict(new { message = "此帳號已註冊。" });

        var options = fido2.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = RandomNumberGenerator.GetBytes(32), Name = username, DisplayName = username },
            AuthenticatorSelection = new AuthenticatorSelection { UserVerification = UserVerificationRequirement.Required },
            AttestationPreference = AttestationConveyancePreference.None
        });
        return Ok(new { ceremonyId = store.CreateCeremony("register", options.ToJson()), options });
    }

    /// <summary>
    /// 註冊第 2 階段：驗證瀏覽器建立的憑證，並將公鑰存入 SQLite。
    /// </summary>
    /// <remarks>
    /// 前端將 register/options 的 ceremonyId 與 navigator.credentials.create 的結果
    /// 序列化為 JSON，放入 {"ceremonyId":"...","credential":{...}} 傳送。
    /// 伺服器取用並刪除挑戰、驗證註冊回應與憑證 ID 唯一性後儲存憑證；
    /// 私鑰不會傳給伺服器。註冊成功不代表已登入，仍須執行登入流程。
    /// </remarks>
    [HttpPost("register")]
    public async Task<IActionResult> Register(RegistrationRequest request, CancellationToken cancellationToken)
    {
        var json = store.ConsumeCeremony(request.CeremonyId, "register");
        if (json is null)
            return BadRequest(new { message = "註冊要求已過期或使用過，請重試。" });
        var options = CredentialCreateOptions.FromJson(json);
        try
        {
            var result = await fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = request.Credential,
                OriginalOptions = options,
                IsCredentialIdUniqueToUserCallback = (args, _) => Task.FromResult(store.Find("credential_id", args.CredentialId) is null)
            }, cancellationToken);
            store.Add(new StoredCredential(options.User.Name, options.User.Id, result.Id, result.PublicKey, result.SignCount));
            return Ok(new { message = "註冊成功，請使用通行金鑰登入。" });
        }
        catch (Fido2VerificationException ex)
        {
            logger.LogWarning(ex, "Passkey registration rejected");
            return BadRequest(new { message = "通行金鑰驗證失敗，請重新註冊。" });
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
        {
            logger.LogWarning(ex, "Duplicate account or credential");
            return Conflict(new { message = "帳號或憑證已註冊。" });
        }
    }

    /// <summary>
    /// 登入第 1 階段：依帳號產生驗證通行金鑰所需的 WebAuthn 選項與挑戰。
    /// </summary>
    /// <remarks>
    /// 前端以 JSON 傳入 {"username":"帳號"}。成功後取得 ceremonyId 與 options；
    /// 將 options 中的二進位欄位解碼後，交給 navigator.credentials.get 使用。
    /// 選項限制使用該帳號的憑證並要求使用者驗證；帳號不存在時回傳 404。
    /// </remarks>
    [HttpPost("login/options")]
    public IActionResult LoginOptions(UsernameRequest request)
    {
        var username = request.Username?.Trim();
        if (string.IsNullOrEmpty(username) || username.Length > 64)
            return BadRequest(new { message = "請輸入有效帳號。" });
        var credential = store.Find("username", username);
        if (credential is null)
            return NotFound(new { message = "帳號尚未註冊。" });
        var options = fido2.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = [new PublicKeyCredentialDescriptor(credential.CredentialId)],
            UserVerification = UserVerificationRequirement.Required
        });
        return Ok(new { ceremonyId = store.CreateCeremony("login", options.ToJson()), options });
    }

    /// <summary>
    /// 登入第 2 階段：驗證通行金鑰簽章，成功後建立登入 Cookie。
    /// </summary>
    /// <remarks>
    /// 前端將 login/options 的 ceremonyId 與 navigator.credentials.get 的結果
    /// 序列化為 JSON，放入 {"ceremonyId":"...","credential":{...}} 傳送。
    /// 伺服器取用並刪除挑戰，確認憑證符合登入選項，以儲存的公鑰及計數器驗證回應，
    /// 更新計數器後簽發 Cookie，並回傳 username。失敗時需重新取得登入選項。
    /// </remarks>
    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest request, CancellationToken cancellationToken)
    {
        var json = store.ConsumeCeremony(request.CeremonyId, "login");
        if (json is null)
            return BadRequest(new { message = "登入要求已過期或使用過，請重試。" });
        var options = AssertionOptions.FromJson(json);
        var credential = store.Find("credential_id", request.Credential.RawId);
        if (credential is null || !options.AllowCredentials.Any(x => x.Id.SequenceEqual(credential.CredentialId)))
            return BadRequest(new { message = "找不到符合的憑證。" });
        try
        {
            var result = await fido2.MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = request.Credential,
                OriginalOptions = options,
                StoredPublicKey = credential.PublicKey,
                StoredSignatureCounter = credential.SignCount,
                IsUserHandleOwnerOfCredentialIdCallback = (args, _) => Task.FromResult(
                    args.UserHandle.SequenceEqual(credential.UserHandle) && args.CredentialId.SequenceEqual(credential.CredentialId))
            }, cancellationToken);
            if (!store.UpdateCounter(credential, result.SignCount))
                return Conflict(new { message = "憑證狀態已變更，請重新登入。" });
            var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, credential.Username)], CookieAuthenticationDefaults.AuthenticationScheme);
            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
            return Ok(new { username = credential.Username });
        }
        catch (Fido2VerificationException ex)
        {
            logger.LogWarning(ex, "Passkey login rejected");
            return BadRequest(new { message = "通行金鑰驗證失敗，請重新登入。" });
        }
    }

    /// <summary>
    /// 登入後查詢目前身分，不執行新的 WebAuthn 驗證。
    /// </summary>
    /// <remarks>
    /// 前端以 GET 呼叫，瀏覽器攜帶登入 Cookie；已登入時回傳 username，
    /// 未登入時回傳 401。頁面載入時可用來還原登入狀態。
    /// </remarks>
    [Authorize]
    [HttpGet("me")]
    public IActionResult Me() => Ok(new { username = User.Identity?.Name });

    /// <summary>
    /// 登入後結束目前的 Cookie 工作階段，不會刪除已註冊的通行金鑰。
    /// </summary>
    /// <remarks>
    /// 前端以 POST 呼叫；成功時清除登入 Cookie 並回傳 204。
    /// 之後若要再次登入，須重新執行 login/options 與 login。
    /// </remarks>
    [HttpPost("logout")]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return NoContent();
    }
}
