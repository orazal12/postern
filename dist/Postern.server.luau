--!strict
-- Postern core scanner. Pure Luau: no Roblox globals, no network, no file access.
-- The plugin feeds it script records; Lune feeds the same records in tests.

local Core = {}

Core.VERSION = "0.1.2"
Core.SEVERITIES = { "critical", "high", "medium", "low" }
Core.CATEGORY_LABELS = {
	backdoor = "Backdoor",
	obfuscation = "Obfuscation",
	secrets = "Secrets",
	injection = "Injection",
	hygiene = "Hygiene",
}

export type Record = {
	path: string?,
	name: string?,
	className: string?,
	parentPath: string?,
	parentClassName: string?,
	source: string?,
	values: { { name: string, className: string, value: string } }?,
	modelScripts: { string }?,
}

export type Finding = {
	rule: string,
	title: string,
	severity: string,
	category: string,
	message: string,
	path: string,
	line: number,
	evidence: string,
	recommendation: string,
}

type Rule = {
	title: string,
	severity: string,
	category: string,
	recommendation: string,
}

type Token = {
	kind: string,
	value: string,
	line: number,
	column: number,
}

local RULES: { [string]: Rule } = {
	["dynamic-code"] = {
		title = "Dynamic code execution",
		severity = "critical",
		category = "backdoor",
		recommendation = "Remove loadstring, or allowlist the exact source it may run.",
	},
	["env-manipulation"] = {
		title = "Environment manipulation",
		severity = "high",
		category = "backdoor",
		recommendation = "Remove getfenv/setfenv so code paths stay visible to review.",
	},
	["numeric-require"] = {
		title = "Numeric module require",
		severity = "high",
		category = "backdoor",
		recommendation = "Confirm the asset ID is owned and pinned; never accept it from a client.",
	},
	["dynamic-require"] = {
		title = "Indirect module load",
		severity = "low",
		category = "backdoor",
		recommendation = "Prefer a literal module path so reviewers can trace the dependency.",
	},
	["value-require"] = {
		title = "Module ID hidden in an object value",
		severity = "critical",
		category = "backdoor",
		recommendation = "Remove the payload object and load a fixed, reviewed module instead.",
	},
	["homoglyph-script-name"] = {
		title = "Script name uses lookalike characters",
		severity = "high",
		category = "backdoor",
		recommendation = "Rename the script and inspect it; mixed alphabets hide malicious files in Explorer.",
	},
	["script-payload-value"] = {
		title = "Script stores a hidden asset payload",
		severity = "critical",
		category = "backdoor",
		recommendation = "Delete the value and the script that reads it. Audit the asset before loading it.",
	},
	["emoji-model-with-scripts"] = {
		title = "Emoji model contains scripts",
		severity = "critical",
		category = "backdoor",
		recommendation = "Delete the model unless every script inside has been reviewed.",
	},
	["asset-load"] = {
		title = "Runtime asset injection",
		severity = "critical",
		category = "backdoor",
		recommendation = "Remove InsertService:LoadAsset; ship trusted assets with the place.",
	},
	["exploit-api"] = {
		title = "Executor-only API",
		severity = "high",
		category = "backdoor",
		recommendation = "Delete executor APIs from place scripts. They do not belong in shipped code.",
	},
	["http-call"] = {
		title = "Outbound HTTP request",
		severity = "medium",
		category = "backdoor",
		recommendation = "Confirm the endpoint is yours, uses HTTPS, and receives no secrets.",
	},
	["debug-library"] = {
		title = "Runtime code patching",
		severity = "medium",
		category = "obfuscation",
		recommendation = "Avoid debug library patching in game code; it hides behavior from static review.",
	},
	["runtime-script"] = {
		title = "Runtime script creation",
		severity = "high",
		category = "injection",
		recommendation = "Create scripts in Studio, not at runtime. If required, use a fixed, reviewed source.",
	},
	["obfuscated-char-chain"] = {
		title = "Character-code obfuscation",
		severity = "medium",
		category = "obfuscation",
		recommendation = "Replace string.char chains with a readable literal and review the decoded text.",
	},
	["encoded-payload"] = {
		title = "Large encoded literal",
		severity = "high",
		category = "obfuscation",
		recommendation = "Decode and review the literal. Remove it if the source is not fully understood.",
	},
	["bytecode-payload"] = {
		title = "Embedded Luau bytecode",
		severity = "critical",
		category = "obfuscation",
		recommendation = "Remove bytecode. Shipped code must keep readable source.",
	},
	["secret-webhook"] = {
		title = "Hardcoded Discord webhook",
		severity = "critical",
		category = "secrets",
		recommendation = "Revoke the webhook and move it to a server you control.",
	},
	["secret-telegram"] = {
		title = "Hardcoded Telegram endpoint",
		severity = "high",
		category = "secrets",
		recommendation = "Revoke the bot token and remove the endpoint from the place.",
	},
	["secret-token"] = {
		title = "Hardcoded API token",
		severity = "critical",
		category = "secrets",
		recommendation = "Revoke the token, rotate the credential, and keep it outside the place.",
	},
	["secret-cookie"] = {
		title = "Roblox session cookie",
		severity = "critical",
		category = "secrets",
		recommendation = "Never handle ROBLOSECURITY in a place. Treat the account as compromised if exposed.",
	},
	["secret-private-key"] = {
		title = "Private key material",
		severity = "critical",
		category = "secrets",
		recommendation = "Revoke the key and remove it from source control immediately.",
	},
	["suspicious-remote-name"] = {
		title = "Sensitive remote name",
		severity = "low",
		category = "hygiene",
		recommendation = "Name remotes by action and validate every argument on the server.",
	},
	["unsafe-remote-parent"] = {
		title = "Remote in a client-editable container",
		severity = "low",
		category = "hygiene",
		recommendation = "Keep remotes in ReplicatedStorage and validate every call.",
	},
	["suspicious-script-name"] = {
		title = "Sensitive script name",
		severity = "low",
		category = "hygiene",
		recommendation = "Confirm the script is yours and that its source is reviewed.",
	},
	["remote-require"] = {
		title = "Client data reaches require()",
		severity = "critical",
		category = "backdoor",
		recommendation = "Never let a remote argument choose a module. Use a fixed allowlist.",
	},
	["remote-loadstring"] = {
		title = "Client data reaches loadstring()",
		severity = "critical",
		category = "backdoor",
		recommendation = "Never compile remote input. This is a remote code execution path.",
	},
	["remote-env"] = {
		title = "Client data reaches getfenv/setfenv",
		severity = "high",
		category = "backdoor",
		recommendation = "Do not let client input select an environment or function scope.",
	},
	["remote-instance"] = {
		title = "Client data reaches Instance.new()",
		severity = "high",
		category = "injection",
		recommendation = "Map client input to a fixed set of class names.",
	},
	["remote-asset"] = {
		title = "Client data reaches LoadAsset()",
		severity = "critical",
		category = "backdoor",
		recommendation = "Never load an asset ID supplied by a client.",
	},
	["remote-http"] = {
		title = "Client data reaches HTTP",
		severity = "high",
		category = "backdoor",
		recommendation = "Do not let remote input choose a URL or request body.",
	},
	["remote-service"] = {
		title = "Client data reaches GetService()",
		severity = "medium",
		category = "hygiene",
		recommendation = "Use a fixed service name; do not accept one from a remote.",
	},
	["remote-request"] = {
		title = "Client data reaches request()",
		severity = "high",
		category = "backdoor",
		recommendation = "Remove executor HTTP APIs from place scripts.",
	},
}

Core.RULES = RULES

local SEVERITY_RANK: { [string]: number } = {
	critical = 4,
	high = 3,
	medium = 2,
	low = 1,
}

function Core.severityRank(severity: string): number
	return SEVERITY_RANK[severity] or 0
end

local function splitLines(source: string): { string }
	local lines = {}
	local start = 1
	while true do
		local newline = string.find(source, "\n", start, true)
		if not newline then
			lines[#lines + 1] = (string.gsub(string.sub(source, start), "\r$", ""))
			break
		end
		lines[#lines + 1] = (string.gsub(string.sub(source, start, newline - 1), "\r$", ""))
		start = newline + 1
	end
	return lines
end

local function longBracketAt(source: string, position: number): (number?, number?)
	if string.sub(source, position, position) ~= "[" then
		return nil, nil
	end
	local cursor = position + 1
	while string.sub(source, cursor, cursor) == "=" do
		cursor += 1
	end
	if string.sub(source, cursor, cursor) ~= "[" then
		return nil, nil
	end
	return cursor - position - 1, cursor + 1
end

local function isNameStart(byte: number): boolean
	return (byte >= 65 and byte <= 90) or (byte >= 97 and byte <= 122) or byte == 95
end

local function isNameChar(byte: number): boolean
	return isNameStart(byte) or (byte >= 48 and byte <= 57)
end

local function tokenize(source: string): { Token }
	local tokens = {}
	local length = #source
	local index = 1
	local line = 1
	local column = 1

	local function bump(count: number)
		for _ = 1, count do
			if index > length then
				return
			end
			if string.byte(source, index) == 10 then
				line += 1
				column = 1
			else
				column += 1
			end
			index += 1
		end
	end

	while index <= length do
		local byte = string.byte(source, index)
		if byte == 10 or byte == 13 or byte == 32 or byte == 9 then
			bump(1)
		elseif byte == 45 and string.byte(source, index + 1) == 45 then
			bump(2)
			local level = longBracketAt(source, index)
			if level ~= nil then
				local close = "]" .. string.rep("=", level) .. "]"
				local contentStart = index + level + 2
				local closePosition = string.find(source, close, contentStart, true)
				if closePosition then
					bump(closePosition + #close - index)
				else
					bump(length - index + 1)
				end
			else
				while index <= length and string.byte(source, index) ~= 10 do
					bump(1)
				end
			end
		elseif byte == 34 or byte == 39 then
			local startIndex = index
			local startLine = line
			local startColumn = column
			local quote = byte
			bump(1)
			local contentStart = index
			local closed = false
			while index <= length do
				local current = string.byte(source, index)
				if current == 92 then
					bump(1)
					if index <= length then
						bump(1)
					end
				elseif current == quote then
					closed = true
					bump(1)
					break
				elseif current == 10 then
					break
				else
					bump(1)
				end
			end
			local contentEnd = if closed then index - 2 else index - 1
			tokens[#tokens + 1] = {
				kind = "string",
				value = string.sub(source, contentStart, contentEnd),
				line = startLine,
				column = startColumn,
			}
			-- startIndex is kept for clarity when debugging token ranges.
			local _ = startIndex
		elseif byte == 91 then
			local level, contentStart = longBracketAt(source, index)
			if level ~= nil then
				local startLine = line
				local startColumn = column
				local close = "]" .. string.rep("=", level) .. "]"
				local closePosition = string.find(source, close, contentStart, true)
				local rawEnd = if closePosition then closePosition + #close - 1 else length
				local contentEnd = if closePosition then closePosition - 1 else length
				tokens[#tokens + 1] = {
					kind = "string",
					value = string.sub(source, contentStart, contentEnd),
					line = startLine,
					column = startColumn,
				}
				bump(rawEnd - index + 1)
			else
				tokens[#tokens + 1] = { kind = "symbol", value = "[", line = line, column = column }
				bump(1)
			end
		elseif isNameStart(byte) then
			local startIndex = index
			local startLine = line
			local startColumn = column
			while index <= length and isNameChar(string.byte(source, index)) do
				bump(1)
			end
			tokens[#tokens + 1] = {
				kind = "name",
				value = string.sub(source, startIndex, index - 1),
				line = startLine,
				column = startColumn,
			}
		elseif byte >= 48 and byte <= 57 then
			local startIndex = index
			local startLine = line
			local startColumn = column
			if
				byte == 48
				and (string.byte(source, index + 1) == 120 or string.byte(source, index + 1) == 88)
			then
				bump(2)
				while index <= length do
					local current = string.byte(source, index)
					if
						(current >= 48 and current <= 57)
						or (current >= 65 and current <= 70)
						or (current >= 97 and current <= 102)
					then
						bump(1)
					else
						break
					end
				end
			else
				while
					index <= length
					and string.byte(source, index) >= 48
					and string.byte(source, index) <= 57
				do
					bump(1)
				end
				if string.byte(source, index) == 46 and string.byte(source, index + 1) ~= 46 then
					bump(1)
					while
						index <= length
						and string.byte(source, index) >= 48
						and string.byte(source, index) <= 57
					do
						bump(1)
					end
				end
				local exponent = string.byte(source, index)
				if exponent == 101 or exponent == 69 then
					bump(1)
					local sign = string.byte(source, index)
					if sign == 43 or sign == 45 then
						bump(1)
					end
					while
						index <= length
						and string.byte(source, index) >= 48
						and string.byte(source, index) <= 57
					do
						bump(1)
					end
				end
			end
			tokens[#tokens + 1] = {
				kind = "number",
				value = string.sub(source, startIndex, index - 1),
				line = startLine,
				column = startColumn,
			}
		else
			local operators = {
				"...",
				"..=",
				"//=",
				"==",
				"~=",
				"<=",
				">=",
				"::",
				"->",
				"+=",
				"-=",
				"*=",
				"/=",
				"%=",
				"^=",
				"..",
				"//",
			}
			local matched = nil
			for _, operator in ipairs(operators) do
				if string.sub(source, index, index + #operator - 1) == operator then
					matched = operator
					break
				end
			end
			if matched then
				tokens[#tokens + 1] =
					{ kind = "symbol", value = matched, line = line, column = column }
				bump(#matched)
			else
				tokens[#tokens + 1] = {
					kind = "symbol",
					value = string.sub(source, index, index),
					line = line,
					column = column,
				}
				bump(1)
			end
		end
	end

	return tokens
end

local function findMatching(tokens: { Token }, openIndex: number): number?
	local open = tokens[openIndex]
	if not open then
		return nil
	end
	local close = if open.value == "("
		then ")"
		elseif open.value == "{" then "}"
		elseif open.value == "[" then "]"
		else nil
	if not close then
		return nil
	end
	local depth = 0
	for index = openIndex, #tokens do
		local value = tokens[index].value
		if value == open.value then
			depth += 1
		elseif value == close then
			depth -= 1
			if depth == 0 then
				return index
			end
		end
	end
	return nil
end

local function contains(text: string, needle: string): boolean
	return string.find(text, needle, 1, true) ~= nil
end

local function trim(text: string): string
	return (string.gsub((string.gsub(text, "^%s+", "")), "%s+$", ""))
end

local function evidenceAt(lines: { string }, line: number): string
	local text = trim(lines[line] or "")
	if #text > 180 then
		return string.sub(text, 1, 177) .. "..."
	end
	return text
end

local function addFinding(
	findings: { Finding },
	seen: { [string]: boolean },
	path: string,
	lines: { string },
	ignored: { [number]: boolean },
	ruleId: string,
	line: number,
	message: string,
	evidenceOverride: string?
)
	if line > 0 and ignored[line] then
		return
	end
	local rule = RULES[ruleId]
	if not rule then
		return
	end
	local key = ruleId .. "|" .. tostring(line)
	if seen[key] then
		return
	end
	seen[key] = true
	findings[#findings + 1] = {
		rule = ruleId,
		title = rule.title,
		severity = rule.severity,
		category = rule.category,
		message = message,
		path = path,
		line = line,
		evidence = evidenceOverride or evidenceAt(lines, line),
		recommendation = rule.recommendation,
	}
end

local EXPLOIT_APIS: { [string]: boolean } = {
	getgenv = true,
	getrenv = true,
	getreg = true,
	hookfunction = true,
	hookmetamethod = true,
	getrawmetatable = true,
	setreadonly = true,
	setclipboard = true,
	request = true,
	http_request = true,
	syn = true,
	KRNL_LOADED = true,
	is_sirhurt_closure = true,
	getconnections = true,
	firesignal = true,
	fireclickdetector = true,
	firetouchinterest = true,
	setthreadidentity = true,
	getthreadidentity = true,
	getnamecallmethod = true,
	setnamecallmethod = true,
	getupvalue = true,
	setupvalue = true,
	getgc = true,
	getloadedmodules = true,
	getscriptbytecode = true,
	getcustomasset = true,
	writefile = true,
	readfile = true,
	listfiles = true,
	makefolder = true,
	delfile = true,
}

local HTTP_METHODS: { [string]: boolean } = {
	GetAsync = true,
	PostAsync = true,
	RequestAsync = true,
}

local DEBUG_METHODS: { [string]: boolean } = {
	setupvalue = true,
	setmetatable = true,
	getupvalue = true,
	getmetatable = true,
}

local SCRIPT_CLASSES: { [string]: boolean } = {
	Script = true,
	LocalScript = true,
	ModuleScript = true,
}

local function scanPatterns(
	tokens: { Token },
	findings: { Finding },
	seen: { [string]: boolean },
	path: string,
	lines: { string },
	ignored: { [number]: boolean }
)
	for index, token in ipairs(tokens) do
		if token.kind ~= "name" then
			continue
		end
		local value = token.value
		local nextToken = tokens[index + 1]
		local previous = tokens[index - 1]
		local isCall = nextToken ~= nil and nextToken.value == "("
		local isMethod = previous ~= nil and (previous.value == ":" or previous.value == ".")
		local isDefinition = previous ~= nil and previous.value == "function"

		if value == "loadstring" and isCall and not isDefinition then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"dynamic-code",
				token.line,
				"`loadstring` compiles a string at runtime. That is a direct route to hidden code."
			)
		elseif (value == "getfenv" or value == "setfenv") and isCall and not isDefinition then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"env-manipulation",
				token.line,
				"`" .. value .. "` changes the environment used by code, which can hide behavior."
			)
		elseif value == "require" and isCall and not isDefinition then
			local argument = tokens[index + 2]
			local hasChildLookup = false
			local hasValue = false
			local depth = 0
			local limit = math.min(index + 22, #tokens)
			for cursor = index + 2, limit do
				local candidate = tokens[cursor]
				if candidate.value == "(" then
					depth += 1
				elseif candidate.value == ")" then
					if depth == 0 then
						break
					end
					depth -= 1
				elseif candidate.kind == "name" then
					if candidate.value == "WaitForChild" or candidate.value == "FindFirstChild" then
						hasChildLookup = true
					elseif candidate.value == "Value" and hasChildLookup then
						hasValue = true
					end
				end
			end
			if hasChildLookup and hasValue then
				addFinding(
					findings,
					seen,
					path,
					lines,
					ignored,
					"value-require",
					token.line,
					"`require` reads a module ID from a child object's `.Value`. The payload is hidden from a source review."
				)
			elseif argument and argument.kind == "number" then
				addFinding(
					findings,
					seen,
					path,
					lines,
					ignored,
					"numeric-require",
					token.line,
					"`require(" .. argument.value .. ")` loads a module by asset ID."
				)
			elseif
				argument
				and argument.kind == "name"
				and argument.value ~= "script"
				and argument.value ~= "game"
			then
				local afterArgument = tokens[index + 3]
				if
					not (
						afterArgument
						and (
							afterArgument.value == "."
							or afterArgument.value == ":"
							or afterArgument.value == "["
						)
					)
				then
					addFinding(
						findings,
						seen,
						path,
						lines,
						ignored,
						"dynamic-require",
						token.line,
						"`require` receives a variable (`"
							.. argument.value
							.. "`), not a literal module path."
					)
				end
			end
		elseif value == "LoadAsset" and isCall and isMethod then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"asset-load",
				token.line,
				"`LoadAsset` injects an asset into the running place at runtime."
			)
		elseif HTTP_METHODS[value] and isCall and isMethod then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"http-call",
				token.line,
				"`" .. value .. "` makes an outbound HTTP request from the place."
			)
		elseif EXPLOIT_APIS[value] and not isDefinition then
			if isCall or (nextToken and nextToken.value == ".") then
				addFinding(
					findings,
					seen,
					path,
					lines,
					ignored,
					"exploit-api",
					token.line,
					"`" .. value .. "` is an executor API and does not belong in a Roblox place."
				)
			end
		elseif value == "debug" and nextToken and nextToken.value == "." then
			local method = tokens[index + 2]
			if method and DEBUG_METHODS[method.value] then
				addFinding(
					findings,
					seen,
					path,
					lines,
					ignored,
					"debug-library",
					token.line,
					"`debug." .. method.value .. "` patches live code and can hide behavior."
				)
			end
		elseif value == "Instance" and nextToken and nextToken.value == "." then
			local method = tokens[index + 2]
			if method and method.value == "new" then
				local open = tokens[index + 3]
				local className = tokens[index + 4]
				if
					open
					and open.value == "("
					and className
					and className.kind == "string"
					and SCRIPT_CLASSES[className.value]
				then
					addFinding(
						findings,
						seen,
						path,
						lines,
						ignored,
						"runtime-script",
						token.line,
						'`Instance.new("'
							.. className.value
							.. '")` builds a code container at runtime.'
					)
				end
			end
		elseif value == "string" and nextToken and nextToken.value == "." then
			local method = tokens[index + 2]
			local open = tokens[index + 3]
			if method and method.value == "char" and open and open.value == "(" then
				local close = findMatching(tokens, index + 3)
				if close then
					local numbers = {}
					for cursor = index + 4, close - 1 do
						if tokens[cursor].kind == "number" then
							numbers[#numbers + 1] = tonumber(tokens[cursor].value)
						end
					end
					if #numbers >= 12 then
						addFinding(
							findings,
							seen,
							path,
							lines,
							ignored,
							"obfuscated-char-chain",
							token.line,
							"`string.char` receives "
								.. tostring(#numbers)
								.. " character codes. This is a common way to hide text."
						)
					end
					if
						#numbers >= 4
						and numbers[1] == 27
						and numbers[2] == 76
						and numbers[3] == 117
						and numbers[4] == 97
					then
						addFinding(
							findings,
							seen,
							path,
							lines,
							ignored,
							"bytecode-payload",
							token.line,
							"`string.char` begins with the Luau bytecode signature (27 76 117 97)."
						)
					end
				end
			end
		end
	end
end

local function base64Ratio(value: string): number
	local allowed = 0
	for index = 1, #value do
		local character = string.sub(value, index, index)
		if string.match(character, "[%w%+%/%=%-%_]") then
			allowed += 1
		end
	end
	if #value == 0 then
		return 0
	end
	return allowed / #value
end

local function secretMatch(value: string, pattern: string, minimumLength: number): boolean
	local match = string.match(value, pattern)
	return match ~= nil and #match >= minimumLength
end

local function scanStrings(
	tokens: { Token },
	findings: { Finding },
	seen: { [string]: boolean },
	path: string,
	lines: { string },
	ignored: { [number]: boolean }
)
	for _, token in ipairs(tokens) do
		if token.kind ~= "string" then
			continue
		end
		local value = token.value
		local lower = string.lower(value)

		if contains(lower, "discord.com/api/webhooks/") then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"secret-webhook",
				token.line,
				"A Discord webhook URL is embedded in the source."
			)
		end
		if contains(lower, "api.telegram.org/bot") then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"secret-telegram",
				token.line,
				"A Telegram bot endpoint is embedded in the source."
			)
		end
		if contains(lower, "roblosecurity") then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"secret-cookie",
				token.line,
				"The text `ROBLOSECURITY` appears in a string. Session cookies must never enter a place."
			)
		end
		if contains(lower, "private key-----") then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"secret-private-key",
				token.line,
				"A PEM private key is embedded in the source."
			)
		end
		if
			secretMatch(value, "ghp_[%w_]+", 20)
			or secretMatch(value, "github_pat_[%w_]+", 20)
			or secretMatch(value, "sk%-[%w_%-]+", 20)
			or secretMatch(value, "AKIA[%w]+", 16)
			or secretMatch(value, "xox[baprs]%-[%w%-]+", 12)
			or secretMatch(value, "AIza[%w_%-]+", 30)
		then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"secret-token",
				token.line,
				"A credential-shaped token is embedded in the source."
			)
		end
		if
			string.find(value, "\n", 1, true) == nil
			and #value >= 240
			and base64Ratio(value) >= 0.94
		then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"encoded-payload",
				token.line,
				"A " .. tostring(#value) .. "-character base64-like literal can hide a payload."
			)
		end
		if
			contains(lower, "\\27lua")
			or contains(lower, "\\27luau")
			or contains(lower, "\\x1blua")
			or (string.byte(value, 1) == 27)
		then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"bytecode-payload",
				token.line,
				"The literal starts with the Luau bytecode signature. Source is hidden."
			)
		end
	end
end

local SINK_RULES = {
	require = { rule = "remote-require", label = "require()" },
	loadstring = { rule = "remote-loadstring", label = "loadstring()" },
	getfenv = { rule = "remote-env", label = "getfenv()" },
	setfenv = { rule = "remote-env", label = "setfenv()" },
	new = { rule = "remote-instance", label = "Instance.new()" },
	LoadAsset = { rule = "remote-asset", label = "LoadAsset()" },
	GetAsync = { rule = "remote-http", label = "HttpService:GetAsync()" },
	PostAsync = { rule = "remote-http", label = "HttpService:PostAsync()" },
	RequestAsync = { rule = "remote-http", label = "HttpService:RequestAsync()" },
	request = { rule = "remote-request", label = "request()" },
	GetService = { rule = "remote-service", label = "GetService()" },
}

local function handlerFunction(tokens: { Token }, index: number): number?
	local nextToken = tokens[index + 1]
	if nextToken and nextToken.value == "=" then
		local functionToken = tokens[index + 2]
		if functionToken and functionToken.value == "function" then
			return index + 2
		end
	end
	if nextToken and (nextToken.value == ":" or nextToken.value == ".") then
		local connect = tokens[index + 2]
		if connect and connect.value == "Connect" then
			local open = tokens[index + 3]
			if open and open.value == "(" then
				local functionToken = tokens[index + 4]
				if functionToken and functionToken.value == "function" then
					return index + 4
				end
			end
		end
	end
	return nil
end

local function parseParams(tokens: { Token }, functionIndex: number): ({ string }?, number?)
	local openIndex = nil
	for index = functionIndex + 1, #tokens do
		local value = tokens[index].value
		if value == "(" then
			openIndex = index
			break
		end
		if value == "end" then
			return nil, nil
		end
	end
	if not openIndex then
		return nil, nil
	end
	local closeIndex = findMatching(tokens, openIndex)
	if not closeIndex then
		return nil, nil
	end
	local names = {}
	local expectName = true
	local inType = false
	local typeDepth = 0
	for index = openIndex + 1, closeIndex - 1 do
		local token = tokens[index]
		if not inType then
			if token.kind == "name" and expectName then
				names[#names + 1] = token.value
				expectName = false
			elseif token.value == "," then
				expectName = true
			elseif token.value == ":" then
				inType = true
				typeDepth = 0
			elseif token.value == "..." then
				expectName = false
			end
		else
			if token.value == "{" or token.value == "(" or token.value == "<" then
				typeDepth += 1
			elseif token.value == "}" or token.value == ")" or token.value == ">" then
				typeDepth = math.max(0, typeDepth - 1)
			elseif token.value == "," and typeDepth == 0 then
				inType = false
				expectName = true
			end
		end
	end
	return names, closeIndex
end

local function findFunctionEnd(tokens: { Token }, closeIndex: number): number
	local stack = { "function" }
	local waitingDo = false
	for index = closeIndex + 1, #tokens do
		local value = tokens[index].value
		if value == "function" then
			table.insert(stack, "function")
		elseif value == "if" then
			table.insert(stack, "if")
		elseif value == "for" or value == "while" then
			table.insert(stack, "loop")
			waitingDo = true
		elseif value == "do" then
			if waitingDo then
				waitingDo = false
			else
				table.insert(stack, "do")
			end
		elseif value == "repeat" then
			table.insert(stack, "repeat")
		elseif value == "end" then
			table.remove(stack)
			if #stack == 0 then
				return index
			end
		elseif value == "until" then
			if stack[#stack] == "repeat" then
				table.remove(stack)
			end
			if #stack == 0 then
				return index
			end
		end
	end
	return #tokens
end

local function collectAliases(
	tokens: { Token },
	bodyStart: number,
	bodyEnd: number,
	tainted: { [string]: boolean }
)
	for _ = 1, 2 do
		for index = bodyStart, bodyEnd do
			if tokens[index].value ~= "local" then
				continue
			end
			local names = {}
			local cursor = index + 1
			while cursor <= bodyEnd do
				local token = tokens[cursor]
				if token.value == "=" then
					break
				elseif token.kind == "name" then
					names[#names + 1] = token.value
					cursor += 1
				elseif token.value == "," then
					cursor += 1
				else
					break
				end
			end
			if tokens[cursor] and tokens[cursor].value == "=" then
				local startLine = tokens[cursor].line
				local taintedRight = false
				local scan = cursor + 1
				while scan <= bodyEnd and tokens[scan].line == startLine do
					if tokens[scan].kind == "name" and tainted[tokens[scan].value] then
						taintedRight = true
						break
					end
					scan += 1
				end
				if taintedRight then
					for _, name in ipairs(names) do
						tainted[name] = true
					end
				end
			end
		end
	end
end

local function sinkAt(tokens: { Token }, index: number)
	local token = tokens[index]
	local name = token.value
	local nextToken = tokens[index + 1]
	local previous = tokens[index - 1]
	if not nextToken or nextToken.value ~= "(" then
		return nil
	end
	local isMethod = previous ~= nil and (previous.value == ":" or previous.value == ".")
	if name == "require" or name == "loadstring" or name == "getfenv" or name == "setfenv" then
		return SINK_RULES[name]
	end
	if
		name == "new"
		and isMethod
		and tokens[index - 2]
		and tokens[index - 2].value == "Instance"
	then
		return SINK_RULES.new
	end
	if name == "LoadAsset" and isMethod then
		return SINK_RULES.LoadAsset
	end
	if HTTP_METHODS[name] and isMethod then
		return SINK_RULES[name]
	end
	if name == "request" and not isMethod then
		return SINK_RULES.request
	end
	if
		name == "GetService"
		and isMethod
		and tokens[index - 2]
		and tokens[index - 2].value == "game"
	then
		return SINK_RULES.GetService
	end
	return nil
end

local function taintedArgument(
	tokens: { Token },
	openIndex: number,
	tainted: { [string]: boolean }
): string?
	local closeIndex = findMatching(tokens, openIndex)
	if not closeIndex then
		return nil
	end
	for index = openIndex + 1, closeIndex - 1 do
		local token = tokens[index]
		if token.kind == "name" and tainted[token.value] then
			return token.value
		end
	end
	return nil
end

local function scanRemotes(
	tokens: { Token },
	findings: { Finding },
	seen: { [string]: boolean },
	path: string,
	lines: { string },
	ignored: { [number]: boolean }
)
	for index, token in ipairs(tokens) do
		if token.value ~= "OnServerEvent" and token.value ~= "OnServerInvoke" then
			continue
		end
		local functionIndex = handlerFunction(tokens, index)
		if not functionIndex then
			continue
		end
		local params, closeIndex = parseParams(tokens, functionIndex)
		if not params or not closeIndex or #params < 2 then
			continue
		end
		local tainted: { [string]: boolean } = {}
		for parameter = 2, #params do
			tainted[params[parameter]] = true
		end
		local bodyEnd = findFunctionEnd(tokens, closeIndex)
		collectAliases(tokens, closeIndex + 1, bodyEnd, tainted)
		for cursor = closeIndex + 1, bodyEnd do
			local sink = sinkAt(tokens, cursor)
			if sink then
				local argument = taintedArgument(tokens, cursor + 1, tainted)
				if argument then
					addFinding(
						findings,
						seen,
						path,
						lines,
						ignored,
						sink.rule,
						tokens[cursor].line,
						"Client-controlled `"
							.. argument
							.. "` reaches `"
							.. sink.label
							.. "` through "
							.. token.value
							.. "."
					)
				end
			end
		end
	end
end

local REMOTE_CLASSES: { [string]: boolean } = {
	RemoteEvent = true,
	RemoteFunction = true,
	UnreliableRemoteEvent = true,
}

local SCRIPT_CLASSES_META: { [string]: boolean } = {
	Script = true,
	LocalScript = true,
	ModuleScript = true,
}

local SUSPICIOUS_REMOTE_PARTS = {
	"admin",
	"grant",
	"give",
	"reward",
	"purchase",
	"donate",
	"robux",
	"cash",
	"money",
	"execute",
	"loadstring",
	"backdoor",
	"hack",
	"exploit",
	"ban",
	"kick",
	"setadmin",
	"setrank",
	"verify",
	"token",
	"cookie",
	"password",
	"secret",
	"webhook",
}

local SUSPICIOUS_SCRIPT_PARTS = {
	"backdoor",
	"hack",
	"exploit",
	"cheat",
	"stealer",
	"grabber",
	"keylogger",
	"virus",
	"worm",
	"payload",
	"bypass",
}

local UNSAFE_REMOTE_PARENTS = {
	Workspace = true,
	StarterPack = true,
	StarterGui = true,
	StarterPlayer = true,
}

local function hasPart(lowerName: string, parts: { string }): string?
	for _, part in ipairs(parts) do
		if contains(lowerName, part) then
			return part
		end
	end
	return nil
end

local function inUnsafeRemoteParent(parentPath: string?): boolean
	if not parentPath then
		return false
	end
	for parent in string.gmatch(parentPath, "[^%.]+") do
		if UNSAFE_REMOTE_PARENTS[parent] then
			return true
		end
	end
	return false
end

local function hasMixedAlphabet(name: string): boolean
	local asciiLetter = false
	local nonAsciiByte = false
	for index = 1, #name do
		local byte = string.byte(name, index)
		if byte >= 128 then
			nonAsciiByte = true
		elseif (byte >= 65 and byte <= 90) or (byte >= 97 and byte <= 122) then
			asciiLetter = true
		end
	end
	return asciiLetter and nonAsciiByte
end

local function hasEmoji(name: string): boolean
	for index = 1, #name do
		local byte = string.byte(name, index)
		if byte == 0xF0 and string.byte(name, index + 1) == 0x9F then
			return true
		end
		if byte == 0xE2 then
			local second = string.byte(name, index + 1)
			if
				second
				and ((second >= 0x98 and second <= 0x9E) or (second >= 0xAC and second <= 0xAF))
			then
				return true
			end
		end
	end
	return false
end

local function scanMetadata(
	record: Record,
	path: string,
	findings: { Finding },
	seen: { [string]: boolean },
	lines: { string },
	ignored: { [number]: boolean }
)
	local className = record.className or ""
	local lowerName = string.lower(record.name or "")
	local evidence = path .. " (" .. className .. ")"
	if className == "Model" then
		local scripts = record.modelScripts
		if scripts and #scripts > 0 and hasEmoji(record.name or "") then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"emoji-model-with-scripts",
				0,
				"Model name contains emoji and `" .. tostring(#scripts) .. "` script(s) inside.",
				path .. "  ·  " .. table.concat(scripts, ", ")
			)
		end
	elseif REMOTE_CLASSES[className] then
		local part = hasPart(lowerName, SUSPICIOUS_REMOTE_PARTS)
		if part then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"suspicious-remote-name",
				0,
				"Remote name contains `"
					.. part
					.. "`, which is common in privileged or economy remotes.",
				evidence
			)
		end
		if inUnsafeRemoteParent(record.parentPath) then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"unsafe-remote-parent",
				0,
				"Remote lives in a client-editable container. Move it to ReplicatedStorage.",
				evidence
			)
		end
	elseif SCRIPT_CLASSES_META[className] then
		if hasMixedAlphabet(record.name or "") then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"homoglyph-script-name",
				0,
				"Script name mixes Latin and non-Latin characters. It can impersonate a legitimate file in Explorer.",
				path .. "  ·  " .. (record.name or "")
			)
		end
		if record.values then
			for _, entry in ipairs(record.values) do
				local numericValue = tonumber(entry.value)
				if entry.className == "NumberPose" and numericValue and numericValue >= 1000 then
					addFinding(
						findings,
						seen,
						path,
						lines,
						ignored,
						"script-payload-value",
						0,
						"Child `"
							.. entry.className
							.. " "
							.. entry.name
							.. "` stores asset ID `"
							.. entry.value
							.. "`. Hidden module loads read exactly this pattern.",
						path
							.. "  ·  "
							.. entry.className
							.. " "
							.. entry.name
							.. " = "
							.. entry.value
					)
				end
			end
		end
		local part = hasPart(lowerName, SUSPICIOUS_SCRIPT_PARTS)
		if part then
			addFinding(
				findings,
				seen,
				path,
				lines,
				ignored,
				"suspicious-script-name",
				0,
				"Script name contains `" .. part .. "`, which deserves a source review.",
				evidence
			)
		end
	end
end

local function buildIgnoredLines(lines: { string }): { [number]: boolean }
	local ignored: { [number]: boolean } = {}
	for index, line in ipairs(lines) do
		local marker = string.find(line, "postern:ignore", 1, true)
		if marker then
			local prefix = string.sub(line, 1, marker - 1)
			if string.match(prefix, "^%s*%-%-") then
				ignored[index + 1] = true
			else
				ignored[index] = true
			end
		end
	end
	return ignored
end

local function compareFindings(left: Finding, right: Finding): boolean
	local leftRank = SEVERITY_RANK[left.severity] or 0
	local rightRank = SEVERITY_RANK[right.severity] or 0
	if leftRank ~= rightRank then
		return leftRank > rightRank
	end
	if left.path ~= right.path then
		return left.path < right.path
	end
	return left.line < right.line
end

function Core.scan(record: Record): { Finding }
	local path = record.path or record.name or "Unknown"
	local lines = splitLines(record.source or "")
	local tokens = tokenize(record.source or "")
	local ignored = buildIgnoredLines(lines)
	local findings = {}
	local seen = {}
	scanPatterns(tokens, findings, seen, path, lines, ignored)
	scanStrings(tokens, findings, seen, path, lines, ignored)
	scanRemotes(tokens, findings, seen, path, lines, ignored)
	scanMetadata(record, path, findings, seen, lines, ignored)
	table.sort(findings, compareFindings)
	return findings
end

function Core.sortFindings(findings: { Finding }): { Finding }
	table.sort(findings, compareFindings)
	return findings
end

function Core.summarize(findings: { Finding })
	local summary = {
		total = 0,
		critical = 0,
		high = 0,
		medium = 0,
		low = 0,
		byCategory = {},
	}
	for _, finding in ipairs(findings) do
		summary.total += 1
		if finding.severity == "critical" then
			summary.critical += 1
		elseif finding.severity == "high" then
			summary.high += 1
		elseif finding.severity == "medium" then
			summary.medium += 1
		elseif finding.severity == "low" then
			summary.low += 1
		end
		local category = summary.byCategory[finding.category]
		summary.byCategory[finding.category] = (category or 0) + 1
	end
	return summary
end



--!nonstrict
-- Postern Studio plugin shell.
-- Run from a local plugin (Plugins folder) or the bundled dist/Postern.rbxmx.
-- Scanner logic lives in Core.luau; this file only reads the place and draws the UI.

if not plugin then
	return
end


local HttpService = game:GetService("HttpService")
local TweenService = game:GetService("TweenService")

local COLOR = {
	bg = Color3.fromRGB(20, 21, 23),
	panel = Color3.fromRGB(28, 30, 33),
	raised = Color3.fromRGB(37, 40, 44),
	code = Color3.fromRGB(16, 17, 19),
	line = Color3.fromRGB(48, 52, 58),
	text = Color3.fromRGB(244, 245, 247),
	muted = Color3.fromRGB(167, 173, 182),
	dim = Color3.fromRGB(115, 122, 132),
	accent = Color3.fromRGB(168, 199, 250),
	critical = Color3.fromRGB(255, 123, 123),
	high = Color3.fromRGB(245, 176, 92),
	medium = Color3.fromRGB(242, 208, 107),
	low = Color3.fromRGB(139, 184, 255),
	ok = Color3.fromRGB(143, 214, 168),
}

local SEVERITY_COLOR = {
	critical = COLOR.critical,
	high = COLOR.high,
	medium = COLOR.medium,
	low = COLOR.low,
}

local FILTERS = {
	{ key = "all", label = "All" },
	{ key = "critical", label = "Crit" },
	{ key = "high", label = "High" },
	{ key = "medium", label = "Med" },
	{ key = "low", label = "Low" },
}

local function create(className, properties, children)
	local instance = Instance.new(className)
	for key, value in pairs(properties or {}) do
		if key ~= "Parent" then
			instance[key] = value
		end
	end
	if children then
		for _, child in ipairs(children) do
			child.Parent = instance
		end
	end
	if properties and properties.Parent then
		instance.Parent = properties.Parent
	end
	return instance
end

local function label(properties)
	local merged = {
		BackgroundTransparency = 1,
		BorderSizePixel = 0,
		Font = Enum.Font.BuilderSans,
		TextColor3 = COLOR.text,
		TextSize = 12,
		TextXAlignment = Enum.TextXAlignment.Left,
		TextYAlignment = Enum.TextYAlignment.Top,
	}
	for key, value in pairs(properties or {}) do
		merged[key] = value
	end
	return create("TextLabel", merged)
end

local function button(properties)
	local merged = {
		AutoButtonColor = false,
		BackgroundColor3 = COLOR.raised,
		BorderSizePixel = 0,
		Font = Enum.Font.BuilderSansMedium,
		TextColor3 = COLOR.text,
		TextSize = 12,
	}
	for key, value in pairs(properties or {}) do
		merged[key] = value
	end
	local instance = create("TextButton", merged)
	create("UICorner", { CornerRadius = UDim.new(0, 7), Parent = instance })
	return instance
end

local function panel(parent, size, position, background)
	local frame = create("Frame", {
		BackgroundColor3 = background or COLOR.panel,
		BorderSizePixel = 0,
		Position = position,
		Size = size,
		Parent = parent,
	})
	create("UICorner", { CornerRadius = UDim.new(0, 8), Parent = frame })
	create("UIStroke", { Color = COLOR.line, Thickness = 1, Transparency = 0.2, Parent = frame })
	return frame
end

local function addHover(instance, baseColor, hoverColor)
	instance.AutoButtonColor = false
	instance.MouseEnter:Connect(function()
		TweenService:Create(
			instance,
			TweenInfo.new(0.12, Enum.EasingStyle.Quad, Enum.EasingDirection.Out),
			{ BackgroundColor3 = hoverColor or baseColor:Lerp(COLOR.text, 0.07) }
		):Play()
	end)
	instance.MouseLeave:Connect(function()
		TweenService:Create(
			instance,
			TweenInfo.new(0.15, Enum.EasingStyle.Quad, Enum.EasingDirection.Out),
			{ BackgroundColor3 = baseColor }
		):Play()
	end)
end

local ContentProvider = game:GetService("ContentProvider")

local ICON = {
	shieldCheck = "rbxassetid://11419712454",
	shield = "rbxassetid://11419715564",
	search = "rbxassetid://11293977875",
	upload = "rbxassetid://11422139020",
	close = "rbxassetid://11293981586",
}

local iconInstances = {}

local function icon(parent, position, size, assetId, color)
	local image = create("ImageLabel", {
		BackgroundTransparency = 1,
		BorderSizePixel = 0,
		Image = assetId,
		ImageColor3 = color,
		Position = position,
		ScaleType = Enum.ScaleType.Fit,
		Size = UDim2.fromOffset(size, size),
		Parent = parent,
	})
	table.insert(iconInstances, image)
	return image
end

local function preloadIcons()
	task.spawn(function()
		pcall(function()
			ContentProvider:PreloadAsync(iconInstances)
		end)
		for _, image in ipairs(iconInstances) do
			image.Image = image.Image
		end
	end)
end

local widgetInfo =
	DockWidgetPluginGuiInfo.new(Enum.InitialDockState.Right, false, false, 500, 720, 380, 560)

local widget
local ok, created = pcall(function()
	return plugin:CreateDockWidgetPluginGuiAsync("PosternWidget_v1", widgetInfo)
end)
if ok then
	widget = created
else
	widget = plugin:CreateDockWidgetPluginGui("PosternWidget_v1", widgetInfo)
end
if not widget then
	return
end

widget.Name = "Postern"
pcall(function()
	widget.Title = "Postern"
end)
widget.Enabled = false

local root = create("Frame", {
	Name = "Root",
	BackgroundColor3 = COLOR.bg,
	BorderSizePixel = 0,
	Size = UDim2.fromScale(1, 1),
	Parent = widget,
})
create("UIGradient", {
	Color = ColorSequence.new(COLOR.bg, Color3.fromRGB(24, 26, 30)),
	Rotation = 90,
	Parent = root,
})

local header = create("Frame", {
	BackgroundTransparency = 1,
	Position = UDim2.new(0, 16, 0, 12),
	Size = UDim2.new(1, -32, 0, 52),
	Parent = root,
})

local logo = create("Frame", {
	BackgroundColor3 = Color3.fromRGB(33, 38, 45),
	BorderSizePixel = 0,
	Position = UDim2.new(0, 0, 0, 0),
	Size = UDim2.fromOffset(24, 24),
	Parent = header,
})
create("UICorner", { CornerRadius = UDim.new(0, 6), Parent = logo })
icon(logo, UDim2.fromOffset(3, 3), 18, ICON.shieldCheck, COLOR.accent)

label({
	Text = "Postern",
	Font = Enum.Font.BuilderSansBold,
	TextColor3 = COLOR.text,
	TextSize = 17,
	Position = UDim2.new(0, 30, 0, -3),
	Size = UDim2.new(0, 160, 0, 22),
	Parent = header,
})
label({
	Text = Core.VERSION,
	TextColor3 = COLOR.dim,
	TextSize = 9,
	Position = UDim2.new(0, 30, 0, 17),
	Size = UDim2.new(0, 80, 0, 12),
	Parent = header,
})

local statusPill = create("Frame", {
	BackgroundColor3 = COLOR.panel,
	BorderSizePixel = 0,
	Position = UDim2.new(1, -88, 0, 0),
	Size = UDim2.fromOffset(88, 22),
	Parent = header,
})
create("UICorner", { CornerRadius = UDim.new(1, 0), Parent = statusPill })
create("UIStroke", { Color = COLOR.line, Thickness = 1, Transparency = 0.35, Parent = statusPill })
local statusDot = create("Frame", {
	BackgroundColor3 = COLOR.ok,
	BorderSizePixel = 0,
	Position = UDim2.new(0, 9, 0.5, -3),
	Size = UDim2.fromOffset(6, 6),
	Parent = statusPill,
})
create("UICorner", { CornerRadius = UDim.new(1, 0), Parent = statusDot })
local statusText = label({
	Text = "Ready",
	TextColor3 = COLOR.ok,
	TextSize = 9,
	Position = UDim2.new(0, 21, 0, 0),
	Size = UDim2.new(1, -28, 1, 0),
	TextYAlignment = Enum.TextYAlignment.Center,
	Parent = statusPill,
})

local tagline = label({
	Text = "Find the doors you didn't build.",
	TextColor3 = COLOR.muted,
	TextSize = 10,
	Position = UDim2.new(0, 0, 0, 34),
	Size = UDim2.new(1, 0, 0, 14),
	Parent = header,
})

local action = create("Frame", {
	BackgroundTransparency = 1,
	Position = UDim2.new(0, 16, 0, 72),
	Size = UDim2.new(1, -32, 0, 32),
	Parent = root,
})

local scanButton = button({
	Text = "Scan place",
	BackgroundColor3 = COLOR.accent,
	TextColor3 = COLOR.bg,
	Font = Enum.Font.BuilderSansMedium,
	TextSize = 12,
	Size = UDim2.new(0, 134, 1, 0),
	Parent = action,
})
icon(scanButton, UDim2.new(0, 13, 0, 10), 12, ICON.search, COLOR.bg)
create("UIStroke", {
	Color = COLOR.accent:Lerp(COLOR.text, 0.35),
	Thickness = 1,
	Transparency = 0.55,
	Parent = scanButton,
})
addHover(scanButton, COLOR.accent, COLOR.accent:Lerp(COLOR.text, 0.1))

local lastScanLabel = label({
	Text = "No scan yet",
	TextColor3 = COLOR.muted,
	TextSize = 10,
	Position = UDim2.new(0, 148, 0, 0),
	Size = UDim2.new(1, -148, 1, 0),
	TextWrapped = true,
	TextYAlignment = Enum.TextYAlignment.Center,
	Parent = action,
})

local statsRow = panel(root, UDim2.new(1, -32, 0, 34), UDim2.new(0, 16, 0, 112), COLOR.panel)
create("UIListLayout", {
	FillDirection = Enum.FillDirection.Horizontal,
	Padding = UDim.new(0, 0),
	SortOrder = Enum.SortOrder.LayoutOrder,
	Parent = statsRow,
})

local statLabels = {}
for index, key in ipairs(Core.SEVERITIES) do
	local item = create("Frame", {
		BackgroundTransparency = 1,
		LayoutOrder = index,
		Size = UDim2.new(0.25, 0, 1, 0),
		Parent = statsRow,
	})
	create("Frame", {
		BackgroundColor3 = SEVERITY_COLOR[key],
		BorderSizePixel = 0,
		Position = UDim2.new(0, 10, 0, 14),
		Size = UDim2.new(0, 6, 0, 6),
		Parent = item,
	})
	statLabels[key] = label({
		Text = "0",
		Font = Enum.Font.BuilderSansBold,
		TextColor3 = SEVERITY_COLOR[key],
		TextSize = 12,
		Position = UDim2.new(0, 22, 0, 4),
		Size = UDim2.new(1, -28, 0, 16),
		Parent = item,
	})
	label({
		Text = string.upper(string.sub(key, 1, 1)) .. string.sub(key, 2),
		TextColor3 = COLOR.muted,
		TextSize = 8,
		Position = UDim2.new(0, 10, 0, 19),
		Size = UDim2.new(1, -16, 0, 10),
		Parent = item,
	})
end

local filterRow = panel(root, UDim2.new(1, -32, 0, 24), UDim2.new(0, 16, 0, 154), COLOR.panel)
create("UIPadding", {
	PaddingBottom = UDim.new(0, 2),
	PaddingLeft = UDim.new(0, 2),
	PaddingRight = UDim.new(0, 2),
	PaddingTop = UDim.new(0, 2),
	Parent = filterRow,
})
create("UIListLayout", {
	FillDirection = Enum.FillDirection.Horizontal,
	Padding = UDim.new(0, 2),
	SortOrder = Enum.SortOrder.LayoutOrder,
	Parent = filterRow,
})

local filterButtons = {}
for index, filter in ipairs(FILTERS) do
	local filterButton = button({
		Text = filter.label,
		BackgroundTransparency = 1,
		TextColor3 = COLOR.muted,
		Font = Enum.Font.BuilderSansMedium,
		TextSize = 9,
		AutomaticSize = Enum.AutomaticSize.X,
		Size = UDim2.new(0, 0, 1, 0),
		Parent = filterRow,
	})
	filterButton.LayoutOrder = index
	create("UIPadding", {
		PaddingLeft = UDim.new(0, 7),
		PaddingRight = UDim.new(0, 7),
		Parent = filterButton,
	})
	filterButtons[filter.key] = filterButton
end

local progressTrack = create("Frame", {
	BackgroundColor3 = COLOR.line,
	BorderSizePixel = 0,
	Position = UDim2.new(0, 16, 0, 182),
	Size = UDim2.new(1, -32, 0, 2),
	Visible = false,
	Parent = root,
})
local progressFill = create("Frame", {
	BackgroundColor3 = COLOR.accent,
	BorderSizePixel = 0,
	Size = UDim2.new(0, 0, 1, 0),
	Parent = progressTrack,
})

local results = create("ScrollingFrame", {
	BackgroundTransparency = 1,
	BorderSizePixel = 0,
	Position = UDim2.new(0, 16, 0, 188),
	Size = UDim2.new(1, -32, 1, -228),
	CanvasSize = UDim2.fromOffset(0, 0),
	AutomaticCanvasSize = Enum.AutomaticSize.Y,
	ScrollBarThickness = 4,
	ScrollBarImageColor3 = COLOR.dim,
	ScrollBarImageTransparency = 0.45,
	ScrollingDirection = Enum.ScrollingDirection.Y,
	Parent = root,
})
create("UIListLayout", {
	Padding = UDim.new(0, 8),
	SortOrder = Enum.SortOrder.LayoutOrder,
	Parent = results,
})
create("UIPadding", {
	PaddingBottom = UDim.new(0, 4),
	PaddingRight = UDim.new(0, 4),
	Parent = results,
})

local footer = create("Frame", {
	BackgroundTransparency = 1,
	Position = UDim2.new(0, 16, 1, -34),
	Size = UDim2.new(1, -32, 0, 22),
	Parent = root,
})
local footerCount = label({
	Text = "0 scripts  ·  0 remotes",
	TextColor3 = COLOR.dim,
	TextSize = 9,
	Size = UDim2.new(1, -108, 1, 0),
	TextYAlignment = Enum.TextYAlignment.Center,
	Parent = footer,
})
local exportButton = button({
	Text = "Export",
	BackgroundColor3 = COLOR.raised,
	TextColor3 = COLOR.muted,
	Font = Enum.Font.BuilderSansMedium,
	TextSize = 9,
	Position = UDim2.new(1, -100, 0, 0),
	Size = UDim2.new(0, 100, 1, 0),
	Parent = footer,
})
icon(exportButton, UDim2.new(0, 9, 0, 5), 12, ICON.upload, COLOR.muted)
addHover(exportButton, COLOR.raised, COLOR.raised:Lerp(COLOR.text, 0.06))

local exportOverlay = create("Frame", {
	BackgroundColor3 = Color3.fromRGB(0, 0, 0),
	BackgroundTransparency = 0.48,
	BorderSizePixel = 0,
	Size = UDim2.fromScale(1, 1),
	Visible = false,
	ZIndex = 20,
	Parent = root,
})

local exportPanel = create("Frame", {
	BackgroundColor3 = COLOR.panel,
	BorderSizePixel = 0,
	Position = UDim2.new(0, 16, 0, 54),
	Size = UDim2.new(1, -32, 1, -108),
	ZIndex = 21,
	Parent = exportOverlay,
})
create("UICorner", { CornerRadius = UDim.new(0, 12), Parent = exportPanel })
create("UIStroke", { Color = COLOR.line, Thickness = 1, Parent = exportPanel })

label({
	Text = "Report JSON",
	Font = Enum.Font.BuilderSansBold,
	TextColor3 = COLOR.text,
	TextSize = 13,
	Position = UDim2.new(0, 14, 0, 12),
	Size = UDim2.new(1, -100, 0, 16),
	ZIndex = 22,
	Parent = exportPanel,
})
label({
	Text = "Copy it into an issue or a review.",
	TextColor3 = COLOR.muted,
	TextSize = 10,
	Position = UDim2.new(0, 14, 0, 30),
	Size = UDim2.new(1, -28, 0, 16),
	ZIndex = 22,
	Parent = exportPanel,
})

local codePanel = create("Frame", {
	BackgroundColor3 = COLOR.code,
	BorderSizePixel = 0,
	Position = UDim2.new(0, 14, 0, 52),
	Size = UDim2.new(1, -28, 1, -146),
	ZIndex = 22,
	Parent = exportPanel,
})
create("UICorner", { CornerRadius = UDim.new(0, 7), Parent = codePanel })
create("UIStroke", { Color = COLOR.line, Thickness = 1, Parent = codePanel })

local reportBox = create("TextBox", {
	BackgroundTransparency = 1,
	BorderSizePixel = 0,
	ClearTextOnFocus = false,
	Font = Enum.Font.Code,
	MultiLine = true,
	Position = UDim2.new(0, 10, 0, 10),
	Size = UDim2.new(1, -20, 1, -20),
	Text = "",
	TextColor3 = COLOR.text,
	TextEditable = true,
	TextSize = 10,
	TextWrapped = true,
	TextXAlignment = Enum.TextXAlignment.Left,
	TextYAlignment = Enum.TextYAlignment.Top,
	ZIndex = 23,
	Parent = codePanel,
})

local reportHint = label({
	Text = "No scan yet.",
	TextColor3 = COLOR.dim,
	TextSize = 9,
	Position = UDim2.new(0, 14, 1, -88),
	Size = UDim2.new(1, -28, 0, 26),
	TextWrapped = true,
	ZIndex = 22,
	Parent = exportPanel,
})

local copyButton = button({
	Text = "Select",
	BackgroundColor3 = COLOR.raised,
	TextColor3 = COLOR.text,
	Font = Enum.Font.BuilderSansMedium,
	TextSize = 10,
	Position = UDim2.new(1, -170, 1, -58),
	Size = UDim2.new(0, 70, 0, 26),
	ZIndex = 22,
	Parent = exportPanel,
})

local closeExportButton = button({
	Text = "Close",
	BackgroundColor3 = COLOR.raised,
	TextColor3 = COLOR.muted,
	Font = Enum.Font.BuilderSansMedium,
	TextSize = 10,
	Position = UDim2.new(1, -92, 1, -58),
	Size = UDim2.new(0, 78, 0, 26),
	ZIndex = 22,
	Parent = exportPanel,
})
icon(closeExportButton, UDim2.new(0, 10, 0, 8), 10, ICON.close, COLOR.muted)
addHover(closeExportButton, COLOR.raised, COLOR.raised:Lerp(COLOR.text, 0.06))
preloadIcons()

local state = {
	findings = {},
	filter = "all",
	scanning = false,
	scanned = false,
	scriptCount = 0,
	remoteCount = 0,
	elapsed = 0,
	cancelled = false,
}

local function pathOf(instance)
	local parts = {}
	local current = instance
	while current and current ~= game do
		table.insert(parts, 1, current.Name)
		current = current.Parent
	end
	return table.concat(parts, ".")
end

local function collectTargets()
	local targets = {}
	local scriptCount = 0
	local remoteCount = 0
	for _, instance in ipairs(game:GetDescendants()) do
		local className = instance.ClassName
		if className == "Script" or className == "LocalScript" or className == "ModuleScript" then
			local ok, source = pcall(function()
				return instance.Source
			end)
			if ok and type(source) == "string" then
				scriptCount += 1
				local values = {}
				for _, child in ipairs(instance:GetChildren()) do
					if child:IsA("ValueBase") or child.ClassName == "NumberPose" then
						local valueOk, value = pcall(function()
							return child.Value
						end)
						if valueOk then
							values[#values + 1] = {
								name = child.Name,
								className = child.ClassName,
								value = tostring(value),
							}
						end
					end
				end
				targets[#targets + 1] = {
					instance = instance,
					path = pathOf(instance),
					name = instance.Name,
					className = className,
					parentPath = pathOf(instance.Parent),
					parentClassName = if instance.Parent then instance.Parent.ClassName else "",
					source = source,
					values = values,
				}
			end
		elseif className == "Model" then
			local modelScripts = {}
			for _, descendant in ipairs(instance:GetDescendants()) do
				if descendant:IsA("LuaSourceContainer") then
					modelScripts[#modelScripts + 1] = descendant.Name
				end
			end
			if #modelScripts > 0 then
				targets[#targets + 1] = {
					instance = instance,
					path = pathOf(instance),
					name = instance.Name,
					className = className,
					parentPath = pathOf(instance.Parent),
					parentClassName = if instance.Parent then instance.Parent.ClassName else "",
					modelScripts = modelScripts,
				}
			end
		elseif
			className == "RemoteEvent"
			or className == "RemoteFunction"
			or className == "UnreliableRemoteEvent"
		then
			remoteCount += 1
			targets[#targets + 1] = {
				instance = instance,
				path = pathOf(instance),
				name = instance.Name,
				className = className,
				parentPath = pathOf(instance.Parent),
				parentClassName = if instance.Parent then instance.Parent.ClassName else "",
			}
		end
	end
	return targets, scriptCount, remoteCount
end

local function openTarget(finding)
	if not finding.target or not finding.target:IsA("LuaSourceContainer") then
		return
	end
	local ok = pcall(function()
		plugin:OpenScript(finding.target, math.max(1, finding.line))
	end)
	if not ok then
		lastScanLabel.Text = "Could not open that script."
	end
end

local function findingRow(finding)
	local row = panel(results, UDim2.new(1, 0, 0, 0), UDim2.new(0, 0, 0, 0), COLOR.panel)
	row.AutomaticSize = Enum.AutomaticSize.Y
	row.ClipsDescendants = true

	local dot = create("Frame", {
		BackgroundColor3 = SEVERITY_COLOR[finding.severity] or COLOR.muted,
		BorderSizePixel = 0,
		Position = UDim2.new(0, 14, 0, 15),
		Size = UDim2.new(0, 7, 0, 7),
		Parent = row,
	})
	create("UICorner", { CornerRadius = UDim.new(1, 0), Parent = dot })

	local content = create("Frame", {
		BackgroundTransparency = 1,
		Position = UDim2.new(0, 30, 0, 9),
		Size = UDim2.new(1, -42, 0, 0),
		AutomaticSize = Enum.AutomaticSize.Y,
		Parent = row,
	})
	create("UIListLayout", {
		Padding = UDim.new(0, 4),
		SortOrder = Enum.SortOrder.LayoutOrder,
		Parent = content,
	})

	local top = create("Frame", {
		BackgroundTransparency = 1,
		Size = UDim2.new(1, 0, 0, 17),
		AutomaticSize = Enum.AutomaticSize.Y,
		Parent = content,
	})
	label({
		Text = finding.title,
		Font = Enum.Font.BuilderSansBold,
		TextColor3 = COLOR.text,
		TextSize = 12,
		Size = UDim2.new(1, -64, 0, 0),
		AutomaticSize = Enum.AutomaticSize.Y,
		TextWrapped = true,
		Parent = top,
	})
	label({
		Text = string.upper(string.sub(finding.severity, 1, 1)) .. string.sub(finding.severity, 2),
		TextColor3 = SEVERITY_COLOR[finding.severity] or COLOR.muted,
		TextSize = 9,
		Size = UDim2.new(0, 56, 0, 17),
		Position = UDim2.new(1, -56, 0, 0),
		TextXAlignment = Enum.TextXAlignment.Right,
		Parent = top,
	})

	local location = finding.path or "Unknown"
	if finding.line and finding.line > 0 then
		location = location .. ":" .. tostring(finding.line)
	end
	label({
		Text = location,
		Font = Enum.Font.Code,
		TextColor3 = COLOR.dim,
		TextSize = 9,
		Size = UDim2.new(1, 0, 0, 13),
		TextTruncate = Enum.TextTruncate.AtEnd,
		Parent = content,
	})

	label({
		Text = finding.message,
		TextColor3 = COLOR.muted,
		TextSize = 11,
		Size = UDim2.new(1, 0, 0, 0),
		AutomaticSize = Enum.AutomaticSize.Y,
		TextWrapped = true,
		Parent = content,
	})

	if finding.evidence and #finding.evidence > 0 then
		local evidenceFrame = create("Frame", {
			BackgroundColor3 = COLOR.code,
			BorderSizePixel = 0,
			Size = UDim2.new(1, 0, 0, 0),
			AutomaticSize = Enum.AutomaticSize.Y,
			Parent = content,
		})
		create("UICorner", { CornerRadius = UDim.new(0, 5), Parent = evidenceFrame })
		create("UIPadding", {
			PaddingBottom = UDim.new(0, 6),
			PaddingLeft = UDim.new(0, 8),
			PaddingRight = UDim.new(0, 8),
			PaddingTop = UDim.new(0, 6),
			Parent = evidenceFrame,
		})
		label({
			Text = finding.evidence,
			Font = Enum.Font.Code,
			TextColor3 = COLOR.text,
			TextSize = 10,
			Size = UDim2.new(1, 0, 0, 0),
			AutomaticSize = Enum.AutomaticSize.Y,
			TextWrapped = true,
			Parent = evidenceFrame,
		})
	end

	label({
		Text = "Fix  " .. finding.recommendation,
		TextColor3 = COLOR.muted,
		TextSize = 10,
		Size = UDim2.new(1, 0, 0, 0),
		AutomaticSize = Enum.AutomaticSize.Y,
		TextWrapped = true,
		Parent = content,
	})

	if finding.target and finding.target:IsA("LuaSourceContainer") then
		local actionRow = create("Frame", {
			BackgroundTransparency = 1,
			Size = UDim2.new(1, 0, 0, 24),
			Parent = content,
		})
		local openButton = button({
			Text = "Open script",
			BackgroundTransparency = 1,
			TextColor3 = COLOR.accent,
			Font = Enum.Font.BuilderSansMedium,
			TextSize = 10,
			TextXAlignment = Enum.TextXAlignment.Left,
			Size = UDim2.new(0, 94, 0, 22),
			Parent = actionRow,
		})
		openButton.MouseButton1Click:Connect(function()
			openTarget(finding)
		end)
	end

	return row
end

local function emptyState(title, body)
	local available = results.AbsoluteSize.Y
	local height = math.clamp(available, 54, 150)
	local compact = height < 100
	local titleY = if compact then 2 else 22
	local bodyY = if compact then 23 else 48
	local empty = create("Frame", {
		BackgroundTransparency = 1,
		Size = UDim2.new(1, 0, 0, height),
		Parent = results,
	})
	label({
		Text = title,
		Font = Enum.Font.BuilderSansBold,
		TextColor3 = COLOR.text,
		TextSize = if compact then 12 else 14,
		TextXAlignment = Enum.TextXAlignment.Center,
		TextYAlignment = Enum.TextYAlignment.Center,
		Size = UDim2.new(1, -12, 0, 20),
		Position = UDim2.new(0, 6, 0, titleY),
		Parent = empty,
	})
	label({
		Text = body,
		TextColor3 = COLOR.muted,
		TextSize = if compact then 10 else 11,
		TextWrapped = true,
		TextXAlignment = Enum.TextXAlignment.Center,
		TextYAlignment = Enum.TextYAlignment.Top,
		Size = UDim2.new(1, -24, 0, height - bodyY),
		Position = UDim2.new(0, 12, 0, bodyY),
		Parent = empty,
	})
end

local function filteredFindings()
	local list = {}
	for _, finding in ipairs(state.findings) do
		if state.filter == "all" or finding.severity == state.filter then
			list[#list + 1] = finding
		end
	end
	return list
end

local function renderList()
	for _, child in ipairs(results:GetChildren()) do
		if child:IsA("GuiObject") then
			child:Destroy()
		end
	end

	local list = filteredFindings()
	if #list == 0 then
		if state.scanning then
			emptyState(
				"Scanning the place",
				"Reading scripts and tracing remote-event inputs. This can take a moment on a large place."
			)
		elseif not state.scanned then
			emptyState(
				"No scan yet",
				"Press Scan place to check every Script, LocalScript, and ModuleScript for backdoors and unsafe remote handlers."
			)
		elseif #state.findings == 0 then
			emptyState(
				"No findings",
				"The gates look shut. Postern did not find a known backdoor pattern in the scripts it could read."
			)
		else
			emptyState("Nothing at this severity", "Change the filter to see the other findings.")
		end
	else
		local limit = math.min(#list, 200)
		for index = 1, limit do
			local row = findingRow(list[index])
			row.LayoutOrder = index
		end
		if #list > limit then
			label({
				Text = string.format(
					"%d more findings. Narrow the filter or open the JSON report.",
					#list - limit
				),
				TextColor3 = COLOR.dim,
				TextSize = 10,
				TextWrapped = true,
				Size = UDim2.new(1, 0, 0, 32),
				Parent = results,
			})
		end
	end
	results.CanvasPosition = Vector2.new(0, 0)
end

local function refreshStats()
	local summary = Core.summarize(state.findings)
	for key, statLabel in pairs(statLabels) do
		statLabel.Text = tostring(summary[key] or 0)
	end
	for _, filter in ipairs(FILTERS) do
		local filterButton = filterButtons[filter.key]
		local count = if filter.key == "all" then summary.total else summary[filter.key]
		filterButton.Text = string.format("%s %d", filter.label, count or 0)
		if state.filter == filter.key then
			filterButton.BackgroundTransparency = 0
			filterButton.BackgroundColor3 = COLOR.accent
			filterButton.TextColor3 = COLOR.bg
		else
			filterButton.BackgroundTransparency = 1
			filterButton.TextColor3 = COLOR.muted
		end
	end
	footerCount.Text =
		string.format("%d scripts  ·  %d remotes", state.scriptCount, state.remoteCount)
end

local function setStatus(text, color)
	statusText.Text = text
	statusText.TextColor3 = color
	statusDot.BackgroundColor3 = color
end

local function applyLayout()
	local height = root.AbsoluteSize.Y
	local compact = height > 0 and height < 400
	tagline.Visible = not compact
	statsRow.Visible = not compact
	header.Size = UDim2.new(1, -32, 0, if compact then 40 else 52)
	action.Position = UDim2.new(0, 16, 0, if compact then 58 else 72)
	statsRow.Position = UDim2.new(0, 16, 0, 112)
	filterRow.Position = UDim2.new(0, 16, 0, if compact then 94 else 154)
	progressTrack.Position = UDim2.new(0, 16, 0, if compact then 122 else 182)
	results.Position = UDim2.new(0, 16, 0, if compact then 128 else 188)
	results.Size = UDim2.new(1, -32, 1, if compact then -168 else -228)
	if compact then
		exportPanel.Position = UDim2.new(0, 8, 0, 8)
		exportPanel.Size = UDim2.new(1, -16, 1, -16)
	else
		exportPanel.Position = UDim2.new(0, 16, 0, 54)
		exportPanel.Size = UDim2.new(1, -32, 1, -108)
	end
end

local function renderAll()
	applyLayout()
	refreshStats()
	renderList()
	local summary = Core.summarize(state.findings)
	if state.scanning then
		setStatus("Scanning", COLOR.accent)
	elseif not state.scanned then
		setStatus("Ready", COLOR.ok)
	elseif summary.critical > 0 then
		setStatus("Critical", COLOR.critical)
	elseif summary.total > 0 then
		setStatus("Review", COLOR.high)
	else
		setStatus("Clean", COLOR.ok)
	end
end

local function buildReport()
	local entries = {}
	for _, finding in ipairs(state.findings) do
		entries[#entries + 1] = {
			rule = finding.rule,
			title = finding.title,
			severity = finding.severity,
			category = finding.category,
			message = finding.message,
			path = finding.path,
			line = finding.line,
			evidence = finding.evidence,
			recommendation = finding.recommendation,
		}
	end
	return {
		tool = "Postern",
		version = Core.VERSION,
		place = game.Name,
		generatedAt = os.date("!%Y-%m-%dT%H:%M:%SZ"),
		scanned = {
			scripts = state.scriptCount,
			remotes = state.remoteCount,
			seconds = tonumber(string.format("%.2f", state.elapsed)),
		},
		summary = Core.summarize(state.findings),
		findings = entries,
	}
end

local function openExport()
	if state.scanning then
		return
	end
	local ok, encoded = pcall(function()
		return HttpService:JSONEncode(buildReport())
	end)
	if ok then
		reportBox.Text = encoded
		reportHint.Text =
			string.format("%d findings. Copy this into a review or an issue.", #state.findings)
	else
		reportBox.Text = "Could not build the report:\n" .. tostring(encoded)
		reportHint.Text = "The place is too large to encode, or the scanner hit an error."
	end
	exportOverlay.Visible = true
end

local function scanPlace()
	if state.scanning then
		return
	end
	state.scanning = true
	state.scanned = false
	state.findings = {}
	state.filter = "all"
	state.scriptCount = 0
	state.remoteCount = 0
	state.elapsed = 0
	state.cancelled = false

	scanButton.Text = "Scanning..."
	scanButton.BackgroundColor3 = COLOR.accent
	scanButton.TextColor3 = COLOR.bg
	progressTrack.Visible = true
	progressFill.Size = UDim2.new(0, 0, 1, 0)
	lastScanLabel.Text = "Collecting scripts..."
	renderAll()

	task.spawn(function()
		local targets, scriptCount, remoteCount = collectTargets()
		state.scriptCount = scriptCount
		state.remoteCount = remoteCount
		local total = #targets
		local start = os.clock()
		local findings = {}

		if total == 0 then
			state.scanning = false
			state.scanned = true
			state.elapsed = os.clock() - start
			progressTrack.Visible = false
			scanButton.Text = "Scan again"
			scanButton.BackgroundColor3 = COLOR.accent
			scanButton.TextColor3 = COLOR.bg
			lastScanLabel.Text = "No scripts or remotes found."
			renderAll()
			return
		end

		for index, target in ipairs(targets) do
			if state.cancelled then
				return
			end
			local ok, result = pcall(Core.scan, target)
			if ok and type(result) == "table" then
				for _, finding in ipairs(result) do
					finding.target = target.instance
					findings[#findings + 1] = finding
				end
			elseif not ok then
				findings[#findings + 1] = {
					rule = "scan-error",
					title = "Scanner error",
					severity = "medium",
					category = "injection",
					message = "Postern could not finish reading this object.",
					path = target.path,
					line = 0,
					evidence = tostring(result),
					recommendation = "Open the object and inspect it manually.",
					target = target.instance,
				}
			end

			if index % 8 == 0 or index == total then
				progressFill.Size = UDim2.new(index / total, 0, 1, 0)
				lastScanLabel.Text = string.format("Scanning %d / %d", index, total)
				if index % 8 == 0 and index < total then
					task.wait()
				end
			end
		end

		if state.cancelled then
			return
		end

		state.findings = Core.sortFindings(findings)
		state.elapsed = os.clock() - start
		state.scanning = false
		state.scanned = true
		progressTrack.Visible = false
		scanButton.Text = "Scan again"
		scanButton.BackgroundColor3 = COLOR.accent
		scanButton.TextColor3 = COLOR.bg
		lastScanLabel.Text = string.format("%d scripts  ·  %d remotes", scriptCount, remoteCount)
		renderAll()
	end)
end

scanButton.MouseButton1Click:Connect(scanPlace)
exportButton.MouseButton1Click:Connect(openExport)

local function setFilter(key)
	state.filter = key
	renderAll()
end

for _, filter in ipairs(FILTERS) do
	filterButtons[filter.key].MouseButton1Click:Connect(function()
		setFilter(filter.key)
	end)
end

closeExportButton.MouseButton1Click:Connect(function()
	exportOverlay.Visible = false
end)

copyButton.MouseButton1Click:Connect(function()
	local ok = pcall(function()
		setclipboard(reportBox.Text)
	end)
	if ok then
		copyButton.Text = "Copied"
		reportHint.Text = "Report copied to the clipboard."
		task.delay(1.5, function()
			copyButton.Text = "Select"
		end)
	else
		reportBox:CaptureFocus()
		reportBox.CursorPosition = #reportBox.Text + 1
		reportBox.SelectionStart = 1
		copyButton.Text = "Selected"
		reportHint.Text = "Text selected. Press Ctrl+C to copy."
	end
end)

local toolbar = plugin:CreateToolbar("Postern")
local toolbarButton = toolbar:CreateButton("Postern", "Scan this place for backdoors", "")
toolbarButton.Click:Connect(function()
	widget.Enabled = not widget.Enabled
	if widget.Enabled then
		renderAll()
	end
end)

plugin.Unloading:Connect(function()
	state.cancelled = true
end)

widget:GetPropertyChangedSignal("AbsoluteSize"):Connect(function()
	applyLayout()
	if not state.scanning then
		renderList()
	end
end)

renderAll()
