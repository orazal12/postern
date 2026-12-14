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

return Core
