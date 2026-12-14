#!/bin/bash
set -euo pipefail

case "$(uname -s)" in
  Darwin) dir="/Library/Application Support/GeminiCli" ;;
  Linux) dir="/etc/gemini-cli" ;;
  *) echo "Unsupported OS"; exit 1 ;;
esac

mkdir -p "$dir/policies"
chown root "$dir" "$dir/policies"
chmod 755 "$dir" "$dir/policies"

settings_tmp="$(mktemp "$dir/.settings.XXXXXX")"
policy_tmp="$(mktemp "$dir/policies/.fleet.XXXXXX")"
trap 'rm -f "$settings_tmp" "$policy_tmp"' EXIT

cat > "$settings_tmp" <<'JSON'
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
JSON

cat > "$policy_tmp" <<'TOML'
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
TOML

chown root "$settings_tmp" "$policy_tmp"
chmod 644 "$settings_tmp" "$policy_tmp"
mv "$settings_tmp" "$dir/settings.json"
mv "$policy_tmp" "$dir/policies/fleet.toml"