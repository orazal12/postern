--!nonstrict
-- Postern Studio plugin shell.
-- Run from a local plugin (Plugins folder) or the bundled dist/Postern.rbxmx.
-- Scanner logic lives in Core.luau; this file only reads the place and draws the UI.

if not plugin then
	return
end

local Core = require(script.Parent.Core) -- POSTERN_CORE_REQUIRE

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
