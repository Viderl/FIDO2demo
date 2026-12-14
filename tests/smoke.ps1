$ErrorActionPreference = 'Stop'
$base = 'http://localhost:5082'
$headers = @{ Origin = $base }

function Post($path, $body, $requestHeaders = $headers) {
    Invoke-WebRequest -SkipHttpErrorCheck -Uri "$base/api/passkey/$path" -Method Post `
        -ContentType 'application/json' -Headers $requestHeaders -Body ($body | ConvertTo-Json -Depth 10)
}

function Expect($condition, $message) {
    if (-not $condition) { throw $message }
}

$me = Invoke-WebRequest -SkipHttpErrorCheck -Uri "$base/api/passkey/me"
Expect ($me.StatusCode -eq 401) 'Unauthenticated user must not have a session.'
$badOrigin = Post 'register/options' @{ username = 'test' } @{ Origin = 'https://example.invalid' }
Expect ($badOrigin.StatusCode -eq 403) 'Unexpected origins must be rejected.'
$missing = Post 'login/options' @{ username = "missing-$([guid]::NewGuid())" }
Expect ($missing.StatusCode -eq 404) 'Unknown accounts must not get login options.'

$username = "test-$([guid]::NewGuid())"
$optionsResponse = Post 'register/options' @{ username = $username }
Expect ($optionsResponse.StatusCode -eq 200) 'Registration options must be issued.'
$options = $optionsResponse.Content | ConvertFrom-Json
Expect ($options.ceremonyId -and $options.options.challenge) 'Registration requires a challenge and ceremony ID.'
$payload = @{
    ceremonyId = $options.ceremonyId
    credential = @{
        id = 'AQ'; rawId = 'AQ'; type = 'public-key'; clientExtensionResults = @{}
        response = @{ clientDataJSON = 'e30'; attestationObject = 'AQ'; transports = @() }
    }
}
$invalid = Post 'register' $payload
Expect ($invalid.StatusCode -eq 400 -and $invalid.Content -match '驗證失敗') 'Invalid credentials must be rejected.'
$replay = Post 'register' $payload
Expect ($replay.StatusCode -eq 400 -and $replay.Content -match '使用過') 'Challenges must be consumed after failure.'
Write-Output 'Smoke tests passed.'
