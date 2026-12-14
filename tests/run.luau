-- Run with: lune run tests/run.luau
local Core = require("../src/Core")

local function scan(source, overrides)
	local record = {
		path = "ServerScriptService/TestScript",
		name = "TestScript",
		className = "Script",
		parentPath = "ServerScriptService",
		parentClassName = "ServerScriptService",
		source = source,
	}
	for key, value in pairs(overrides or {}) do
		record[key] = value
	end
	return Core.scan(record)
end

local function has(findings, rule)
	for _, finding in ipairs(findings) do
		if finding.rule == rule then
			return finding
		end
	end
	return nil
end

local function expect(condition, message)
	if not condition then
		error(message, 2)
	end
end

local cases = {}

cases[#cases + 1] = function()
	local findings = scan("local x = 1\nloadstring('print(1)')\n")
	local finding = has(findings, "dynamic-code")
	expect(finding, "loadstring should raise dynamic-code")
	expect(finding.line == 2, "loadstring line should be 2")
end

cases[#cases + 1] = function()
	local source = [[
local Remote = game:GetService("ReplicatedStorage"):WaitForChild("Run")
Remote.OnServerEvent:Connect(function(player, payload)
	require(payload)
end)
]]
	local findings = scan(source)
	expect(
		has(findings, "remote-require"),
		"remote payload passed to require should raise remote-require"
	)
end

cases[#cases + 1] = function()
	local source = [[
local Remote = game:GetService("ReplicatedStorage"):WaitForChild("Make")
Remote.OnServerInvoke = function(player, className)
	return Instance.new(className)
end
]]
	local findings = scan(source)
	expect(
		has(findings, "remote-instance"),
		"remote payload passed to Instance.new should raise remote-instance"
	)
end

cases[#cases + 1] = function()
	local source = [[
local Remote = game:GetService("ReplicatedStorage"):WaitForChild("Say")
Remote.OnServerEvent:Connect(function(player, message)
	print(message)
end)
]]
	local findings = scan(source)
	expect(#findings == 0, "printing a remote argument should be safe")
end

cases[#cases + 1] = function()
	local findings = scan("-- loadstring('x')\nlocal text = 'loadstring and Discord webhook'\n")
	expect(#findings == 0, "comments and strings should not trigger pattern rules")
end

cases[#cases + 1] = function()
	local findings = scan(
		"local url = 'https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz'\n"
	)
	expect(has(findings, "secret-webhook"), "Discord webhook should raise secret-webhook")
end

cases[#cases + 1] = function()
	local findings = scan("loadstring('x') -- postern:ignore\n")
	expect(#findings == 0, "postern:ignore should suppress the line")
end

cases[#cases + 1] = function()
	local findings = scan("require(12345)\n")
	expect(has(findings, "numeric-require"), "numeric require should raise numeric-require")
end

cases[#cases + 1] = function()
	local findings = scan('local Module = require(script:WaitForChild("Sync", 4).Value)\n', {
		values = {
			{ name = "Sync", className = "NumberPose", value = "122087326134127" },
		},
	})
	expect(has(findings, "value-require"), "require of a child .Value should raise value-require")
	expect(
		has(findings, "script-payload-value"),
		"NumberPose payload should raise script-payload-value"
	)
end

cases[#cases + 1] = function()
	local findings = scan("", {
		path = "Workspace.Model.Pаckаgе",
		name = "Pаckаgе",
		className = "Script",
	})
	expect(
		has(findings, "homoglyph-script-name"),
		"mixed Latin/Cyrillic name should raise homoglyph-script-name"
	)
end

cases[#cases + 1] = function()
	local findings = scan("", {
		path = "Workspace.Model.Package",
		name = "Package",
		className = "Script",
	})
	expect(
		not has(findings, "homoglyph-script-name"),
		"plain ASCII name should not raise homoglyph-script-name"
	)
end

cases[#cases + 1] = function()
	local findings = scan("", {
		path = "Workspace.🚀 Free Model",
		name = "🚀 Free Model",
		className = "Model",
		modelScripts = { "Backdoor" },
	})
	expect(
		has(findings, "emoji-model-with-scripts"),
		"emoji model with scripts should raise emoji-model-with-scripts"
	)
end

cases[#cases + 1] = function()
	local findings = scan("", {
		path = "Workspace.🚀 Empty",
		name = "🚀 Empty",
		className = "Model",
		modelScripts = {},
	})
	expect(
		not has(findings, "emoji-model-with-scripts"),
		"emoji model without scripts should not raise emoji-model-with-scripts"
	)
end

cases[#cases + 1] = function()
	local findings = scan("", {
		path = "Workspace.Plain Model",
		name = "Plain Model",
		className = "Model",
		modelScripts = { "Thing" },
	})
	expect(
		not has(findings, "emoji-model-with-scripts"),
		"ASCII model with scripts should not raise emoji-model-with-scripts"
	)
end

cases[#cases + 1] = function()
	local findings = scan("", {
		path = "ReplicatedStorage/SendAdmin",
		name = "SendAdmin",
		className = "RemoteEvent",
		parentPath = "ReplicatedStorage",
		parentClassName = "ReplicatedStorage",
	})
	expect(
		has(findings, "suspicious-remote-name"),
		"privileged remote name should raise suspicious-remote-name"
	)
end

local passed = 0
for index, case in ipairs(cases) do
	local ok, err = pcall(case)
	if not ok then
		error(string.format("case %d failed: %s", index, tostring(err)), 0)
	end
	passed += 1
end

print(string.format("%d tests passed", passed))
