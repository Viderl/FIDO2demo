# FIDO2 通行金鑰 POC

以 ASP.NET Core MVC Controller、Vue 3、SQLite 和 Fido2 套件示範通行金鑰註冊、登入與登出。帳號及公鑰存於 SQLite；私鑰由使用者的驗證器保管。

## 本機執行

需求：.NET 10 SDK、Node.js 20.19+ 或 22.12+，以及支援 WebAuthn 的瀏覽器和驗證器（例如 Windows Hello 或安全金鑰）。

```powershell
cd frontend
npm install
npm run build
cd ..
dotnet run --project .\Fido2Poc --launch-profile http
```

開啟 http://localhost:5082，輸入帳號並註冊，再使用同一帳號登入。SQLite 檔案位於 `Fido2Poc\fido2.db`；停止程式後刪除該檔可清除測試帳號。

WebAuthn 需要安全環境：本機的 `localhost` 可使用 HTTP；其他主機必須使用 HTTPS。若變更網址，須同時調整 `Fido2Poc\appsettings.json` 中的 `Fido2:Origin`、`Fido2:RpId`、`AllowedHosts` 與監聽網址；RP ID 必須符合瀏覽器存取的網域。通行金鑰與 RP ID 綁定，變更網域後需重新註冊。

## 驗證

啟動網站後，使用 PowerShell 7 執行 `.\tests\smoke.ps1`，檢查來源限制、未登入存取、無效憑證與挑戰重放。完整登入流程仍需使用支援 WebAuthn 的瀏覽器和驗證器。

## POC 限制

每個帳號只能註冊一個憑證；任何人均可註冊尚未使用的帳號，沒有帳號身分確認、帳號復原、憑證管理、頻率限制或正式部署設定。驗證要求使用者驗證，挑戰有效期五分鐘且只能使用一次。此範例不應直接用於正式環境。
