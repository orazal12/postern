# Postern

![Postern banner](assets/banner.svg)

**Find the doors you didn't build.**

Postern is a local-first Roblox Studio plugin that scans a place for backdoors,
leaked secrets, and unsafe remote-event handlers. It reads script source, traces
client-controlled arguments into dangerous sinks, and reports findings with a
path, line number, evidence, and a fix.

No network calls. No source upload. No execution of scanned code.

## Install

1. Download `Postern.rbxmx` from the [latest release](https://github.com/orazal12/postern/releases/latest).
2. Drop it into your Roblox Studio **Plugins** folder.
3. Restart Studio.
4. Open the **Plugins** tab, click **Postern**, then **Scan place**.

To find the Plugins folder, open the Plugins tab in Studio and use **Plugins Folder**.

## What it checks

| Area | Examples |
| --- | --- |
| Dynamic code | `loadstring`, `getfenv` / `setfenv`, indirect `require` |
| Remote taint | A `RemoteEvent` or `RemoteFunction` argument reaching `require`, `loadstring`, `Instance.new`, `InsertService:LoadAsset`, `HttpService`, or `game:GetService` |
| Backdoor patterns | Numeric module requires, module IDs read from child `.Value` objects, `NumberPose` payloads, lookalike script names, emoji-named models containing scripts, runtime creation of `Script` / `LocalScript`, executor APIs, `debug` patching |
| Leaked secrets | Discord webhooks, Telegram bot URLs, `ROBLOSECURITY`, GitHub/npm/AWS/Slack/Google tokens, private keys |
| Obfuscation | Long base64-like literals, `string.char` bytecode signatures, embedded Luau bytecode |
| Hygiene | Privileged remote names, remotes in client-editable containers, suspicious script names |

Postern handles comments and strings correctly: the word `loadstring` inside a
comment or a string does not trigger a finding.

## Remote taint

The useful part is not a list of banned words. It is the path.

```lua
local Remote = game:GetService("ReplicatedStorage"):WaitForChild("Run")
Remote.OnServerEvent:Connect(function(player, payload)
	require(payload) -- client controls a module load
end)
```

Postern binds `payload` to the remote handler, follows local aliases, and reports
the sink with the handler's line number. The same pass covers
`OnServerInvoke` assignments.

## Suppressing a finding

That false positive is one line away:

```lua
loadstring(vettedSource) -- postern:ignore
```

A standalone `-- postern:ignore` suppresses the next line. Use it with a reason
in the surrounding code.

## Export

**Export** produces a report with:

- place name
- scan counts and elapsed time
- severity summary
- every finding, including rule ID, path, line, evidence, and recommendation

The report may contain source excerpts and secrets. Redact it before posting it
publicly.

## Limits

Postern is a static, source-level scanner.

- It only reads scripts Studio exposes to plugins.
- It does not execute scripts, decompile bytecode, or inspect runtime state.
- Taint analysis follows local aliases in one function. It does not follow values
  through module boundaries, tables, or custom wrappers.
- Findings are leads, not proof. Review the evidence before deleting code.
- A clean scan means no known pattern matched. It does not mean a place is safe.

## Development

Requirements: [Lune](https://github.com/lune-org/lune) and, optionally,
[Luau](https://github.com/luau-lang/luau) for a syntax check.

```sh
lune run tests/run.luau
lune run build.luau
```

`build.luau` concatenates `src/Core.luau` and `src/Main.server.luau` into a
single Script, then writes:

- `dist/Postern.server.luau` — readable bundle
- `dist/Postern.rbxmx` — installable Studio plugin

The Core module is plain Luau with no Roblox globals. It can be tested outside
Studio; the UI shell cannot.

## Project layout

```
src/Core.luau          scanner: tokenizer, rules, taint pass
src/Main.server.luau   Studio dock widget and place traversal
tests/run.luau         assert-based scanner tests
build.luau             single-file plugin builder
dist/Postern.rbxmx     installable plugin
```

## License

MIT © 2026 Orazal
