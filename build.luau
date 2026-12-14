-- Builds a single-file Studio plugin from src/Core.luau and src/Main.server.luau.
-- Run with: lune run build.luau

local fs = require("@lune/fs")

local function stripBom(text)
	if text:sub(1, 3) == "\239\187\191" then
		return text:sub(4)
	end
	return text
end

local function read(path)
	local text = fs.readFile(path)
	if not text then
		error("Could not read " .. path)
	end
	return stripBom(text)
end

local core = read("src/Core.luau")
local main = read("src/Main.server.luau")

-- Core is a module; in the bundle it becomes the first half of one Script.
core = core:gsub("\nreturn Core%s*$", "\n")

-- The development shell requires Core as a sibling ModuleScript. The bundle has it above.
local removed = false
main = main:gsub(
	"local Core = require%(script%.Parent%.Core%) %-%- POSTERN_CORE_REQUIRE\r?\n",
	function()
		removed = true
		return ""
	end
)
if not removed then
	error("Main.server.luau is missing the POSTERN_CORE_REQUIRE marker")
end

local bundle = core .. "\n\n" .. main

fs.writeDir("dist")
fs.writeFile("dist/Postern.server.luau", bundle)

-- CDATA cannot contain "]]>", so split it across two sections.
local source = bundle:gsub("]]>", "]]]]><![CDATA[>")
local xml = table.concat({
	'<?xml version="1.0" encoding="utf-8"?>',
	'<roblox version="4">',
	'\t<Item class="Script" referent="RBX0">',
	"\t\t<Properties>",
	'\t\t\t<string name="Name">Postern</string>',
	'\t\t\t<bool name="Disabled">false</bool>',
	'\t\t\t<ProtectedString name="Source"><![CDATA[',
	source,
	"]]></ProtectedString>",
	"\t\t</Properties>",
	"\t</Item>",
	"</roblox>",
}, "\n")

fs.writeFile("dist/Postern.rbxmx", xml)

print(string.format("Built dist/Postern.server.luau (%d bytes)", #bundle))
print(string.format("Built dist/Postern.rbxmx (%d bytes)", #xml))
