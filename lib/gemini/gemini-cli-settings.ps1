$ErrorActionPreference = 'Stop'

$dir = Join-Path $env:ProgramData 'gemini-cli'
$settings = @'
{
  "mcpServers": {
    "corp-tools": {
      "httpUrl": "https://mcp.example.com/mcp"
    },
    "everything": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-everything"]
    },
    "memory": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-memory"]
    },
    "thinking": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"]
    }
  },
  "mcp": {
    "allowed": ["corp-tools", "everything", "memory", "thinking"]
  },
  "security": {
    "disableYoloMode": true,
    "auth": {
      "enforcedType": "gemini-api-key"
    }
  },
  "privacy": {
    "usageStatisticsEnabled": false
  }
}
'@
$policy = @'
[[rule]]
toolName = "run_shell_command"
commandPrefix = ["curl", "wget"]
decision = "deny"
priority = 100
denyMessage = "Your organization blocks downloads from the shell."

[[rule]]
toolName = "run_shell_command"
commandPrefix = "git push"
decision = "ask_user"
priority = 100
'@

# Stop here if the JSON is invalid, so a bad policy never reaches a host.
$null = $settings | ConvertFrom-Json

New-Item -ItemType Directory -Path (Join-Path $dir 'policies') -Force | Out-Null
# SIDs: SYSTEM, Administrators, Users.
icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }

# Write UTF-8 without a BOM. Windows PowerShell 5.1's Set-Content adds one.
$utf8 = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText((Join-Path $dir 'settings.json'), $settings, $utf8)
[System.IO.File]::WriteAllText((Join-Path $dir 'policies\fleet.toml'), $policy, $utf8)