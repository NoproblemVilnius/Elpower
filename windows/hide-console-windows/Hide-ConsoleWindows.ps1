#Requires -Version 5.1
<#
.SYNOPSIS
  Находит фоновые запуски, которые показывают чёрные окна консоли, и переводит их на скрытый запуск.

.DESCRIPTION
  Режимы:
    Audit    (по умолчанию) - ничего не меняет. Показывает список: источник, как часто, что запускает,
             видно ли окно и что будет сделано. Сохраняет CSV в BackupDir.
    Apply    - перед каждым изменением делает бэкап (Export-ScheduledTask / reg export / копия ярлыка)
             и перенастраивает запуск на скрытый. Ничего не останавливает и не отключает.
    Verify   - по журналу изменений показывает LastTaskResult каждой изменённой задачи.
    Rollback - возвращает всё из бэкапов (в обратном порядке).
    Watch    - N минут ловит запуски консольных процессов в сеансе пользователя и пишет, кто их запустил
             (для источников, которых нет в Планировщике: например, программа сама вызывает cmd/git).

  Правила перенастройки:
    python.exe/py.exe -> pythonw.exe/pyw.exe, если скрипт найден и не использует консоль
                         (sys.stdout/stderr, input(), subprocess, os.system). Иначе - скрытый VBS-запуск,
                         чтобы дочерние процессы тоже остались скрытыми.
    powershell/pwsh   -> добавляются -WindowStyle Hidden -NonInteractive + скрытый VBS-запуск
                         (один -WindowStyle Hidden всё равно мелькает на долю секунды).
    .bat/.cmd/cmd.exe/node.exe/прочие консольные exe -> скрытый VBS-запуск (wscript, окно 0).
    VBS-обёртка ждёт завершения и возвращает код выхода, поэтому LastTaskResult остаётся честным.

  Не трогает: задачи \Microsoft\*, задачи от SYSTEM/служебных учёток и задачи «Выполнять для всех
  пользователей» (они и так работают в сеансе 0, окон не видно), службы (сеанс 0 - окон нет; только
  показываются в списке). Режим «для всех пользователей» автоматически НЕ включается: для него нужен
  пароль или S4U, а S4U лишает задачу сетевых учётных данных - это может сломать почту/GitHub/сетевые
  диски. Кандидаты лишь помечаются в списке.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1                 # аудит
  powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1 -Mode Apply     # применить
  powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1 -Mode Apply -RunNow
  powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1 -Mode Verify
  powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1 -Mode Rollback
  powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1 -Mode Watch -Minutes 15
#>
[CmdletBinding()]
param(
    [ValidateSet('Audit', 'Apply', 'Verify', 'Rollback', 'Watch')]
    [string]$Mode = 'Audit',
    [string]$BackupDir = 'C:\Users\itshnik\task-backup',
    [string]$LauncherDir = 'C:\Users\itshnik\hidden-launchers',
    # Apply/Verify: сразу запустить изменённые задачи (кроме уже работающих) и проверить результат.
    [switch]$RunNow,
    # Apply: менять только источники, имя которых совпадает с одним из шаблонов (-like). Пусто = все.
    [string[]]$Only = @(),
    # Apply: никогда не менять источники с такими именами (-like).
    [string[]]$Exclude = @(),
    # Watch: сколько минут наблюдать.
    [int]$Minutes = 10
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$Stamp        = Get-Date -Format 'yyyyMMdd-HHmmss'
$ChangeLog    = Join-Path $BackupDir 'changes.json'
$VbsPath      = Join-Path $LauncherDir 'run-hidden.vbs'
$WScriptExe   = Join-Path $env:SystemRoot 'System32\wscript.exe'
$ConsoleNames = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'python.exe', 'python3.exe', 'py.exe',
                  'node.exe', 'wsl.exe', 'bash.exe', 'cscript.exe', 'php.exe', 'java.exe', 'git.exe')
$HiddenNames  = @('wscript.exe', 'pythonw.exe', 'pyw.exe', 'pythonw3.exe', 'javaw.exe', 'conhost.exe')

# ----------------------------------------------------------------------------- helpers

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SafeName([string]$s) {
    $clean = ($s -replace '[^A-Za-z0-9_.-]', '_').Trim('_')
    if ($clean.Length -gt 60) { $clean = $clean.Substring($clean.Length - 60) }
    $md5 = [Security.Cryptography.MD5]::Create()
    $h = ($md5.ComputeHash([Text.Encoding]::UTF8.GetBytes($s)) | Select-Object -First 4 | ForEach-Object { $_.ToString('x2') }) -join ''
    "$clean-$h"
}

function Get-PeSubsystem([string]$path) {
    # 2 = GUI, 3 = консоль, $null = не PE / не прочитать
    $fs = $null
    try {
        $fs = [IO.File]::OpenRead($path)
        $br = New-Object IO.BinaryReader($fs)
        if ($br.ReadUInt16() -ne 0x5A4D) { return $null }
        $fs.Position = 0x3C; $pe = $br.ReadInt32(); $fs.Position = $pe
        if ($br.ReadUInt32() -ne 0x4550) { return $null }
        $fs.Position = $pe + 4 + 20 + 68
        return [int]$br.ReadUInt16()
    } catch { return $null } finally { if ($fs) { $fs.Dispose() } }
}

function Resolve-Exe([string]$exe, [string]$workDir) {
    $e = [Environment]::ExpandEnvironmentVariables($exe.Trim().Trim('"'))
    if ([IO.Path]::IsPathRooted($e)) { return $e }
    if ($workDir) {
        $c = Join-Path ([Environment]::ExpandEnvironmentVariables($workDir.Trim('"'))) $e
        if (Test-Path -LiteralPath $c -PathType Leaf) { return $c }
    }
    $cmd = Get-Command $e -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $e
}

function Split-Args([string]$s) {
    $out = New-Object Collections.Generic.List[string]
    if (-not $s) { return ,$out.ToArray() }
    $cur = New-Object Text.StringBuilder; $inq = $false; $has = $false
    foreach ($ch in $s.ToCharArray()) {
        if ($ch -eq '"') { $inq = -not $inq; $has = $true; continue }
        if (-not $inq -and [char]::IsWhiteSpace($ch)) {
            if ($has -or $cur.Length) { $out.Add($cur.ToString()); [void]$cur.Clear(); $has = $false }
            continue
        }
        [void]$cur.Append($ch)
    }
    if ($has -or $cur.Length) { $out.Add($cur.ToString()) }
    return ,$out.ToArray()
}

function Get-LaunchKind([string]$resolved) {
    $leaf = [IO.Path]::GetFileName($resolved).ToLowerInvariant()
    $ext  = [IO.Path]::GetExtension($resolved).ToLowerInvariant()
    if ($ext -in '.bat', '.cmd') { return 'batch' }
    if ($ext -eq '.ps1') { return 'ps1file' }
    if ($ext -eq '.py')  { return 'pyfile' }
    if ($ext -in '.vbs', '.js', '.wsf') { return 'gui' }
    if ($leaf -in $HiddenNames) { return 'gui' }
    if ($leaf -in 'python.exe', 'python3.exe', 'py.exe') { return 'python' }
    if ($leaf -in 'powershell.exe', 'pwsh.exe') { return 'powershell' }
    if ($leaf -eq 'cmd.exe') { return 'cmd' }
    if ($leaf -eq 'node.exe') { return 'node' }
    $sub = $null
    if (Test-Path -LiteralPath $resolved -PathType Leaf) { $sub = Get-PeSubsystem $resolved }
    if ($sub -eq 3) { return 'console' }
    if ($sub -eq 2) { return 'gui' }
    if ($leaf -in $ConsoleNames) { return 'console' }
    return 'unknown'
}

function Get-PythonScriptPath([string[]]$tokens, [string]$workDir) {
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $t = $tokens[$i]
        if ($t -in '-m', '-c') { return $null }            # модуль / код - файл не найти
        if ($t -in '-X', '-W') { $i++; continue }
        if ($t.StartsWith('-')) { continue }
        $p = [Environment]::ExpandEnvironmentVariables($t)
        if (-not [IO.Path]::IsPathRooted($p) -and $workDir) { $p = Join-Path ([Environment]::ExpandEnvironmentVariables($workDir.Trim('"'))) $p }
        if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
        return $null
    }
    return $null
}

function Test-PythonNeedsConsole([string]$scriptPath) {
    if (-not $scriptPath) { return $true }
    $text = Get-Content -LiteralPath $scriptPath -Raw -ErrorAction SilentlyContinue
    if (-not $text) { return $true }
    return [bool]($text -match 'sys\.std(out|err|in)|\binput\(|\bsubprocess\b|os\.system|os\.popen|\bgetpass\b|msvcrt')
}

function Format-Trigger($t) {
    $cls = $t.CimClass.CimClassName -replace '^MSFT_Task', '' -replace 'Trigger$', ''
    $at = ''
    if ($t.StartBoundary -and $t.StartBoundary -match 'T(\d\d:\d\d)') { $at = " в $($Matches[1])" }
    $s = switch ($cls) {
        'Time'               { "по времени с $($t.StartBoundary)" }
        'Daily'              { if ($t.DaysInterval -gt 1) { "каждые $($t.DaysInterval) дн.$at" } else { "ежедневно$at" } }
        'Weekly'             { "еженедельно$at" }
        'Monthly'            { "ежемесячно$at" }
        'MonthlyDOW'         { "ежемесячно$at" }
        'Logon'              { if ($t.UserId) { "при входе $($t.UserId)" } else { 'при входе любого пользователя' } }
        'Boot'               { 'при загрузке' }
        'Idle'               { 'при простое' }
        'Event'              { 'по событию журнала' }
        'SessionStateChange' { 'при смене сеанса (блокировка/подключение)' }
        'Registration'       { 'при создании/изменении задачи' }
        default              { $cls }
    }
    if ($t.Repetition -and $t.Repetition.Interval) {
        try {
            $ts = [Xml.XmlConvert]::ToTimeSpan($t.Repetition.Interval)
            $iv = if ($ts.TotalHours -ge 1 -and $ts.Minutes -eq 0) { "$([int]$ts.TotalHours) ч" } elseif ($ts.TotalMinutes -ge 1) { "$([int]$ts.TotalMinutes) мин" } else { "$([int]$ts.TotalSeconds) с" }
            $s += ", повтор каждые $iv"
            if ($t.Repetition.Duration) { $s += " в течение $($t.Repetition.Duration)" } else { $s += ' бесконечно' }
        } catch { $s += ", повтор $($t.Repetition.Interval)" }
    }
    if ($t.PSObject.Properties['Enabled'] -and $t.Enabled -eq $false) { $s += ' [триггер выключен]' }
    $s
}

function Format-Result($code) {
    if ($null -eq $code) { return '' }
    switch ([int64]$code) {
        0          { '0 (успешно)' }
        267009     { '0x41301 (выполняется сейчас)' }
        267011     { '0x41303 (ещё не запускалась)' }
        267014     { '0x41306 (остановлена пользователем)' }
        267015     { '0x41307 (нет активного сеанса)' }
        2147942402 { '0x80070002 (файл не найден)' }
        2147942401 { '0x80070001 (неверная функция / ошибка cmd)' }
        default    { '0x{0:X} ({1})' -f ([int64]$code), $code }
    }
}

function Test-ManualQuoting([string]$kind, [string]$argsLine) {
    # Аргументы, которые при переносе в .cmd могут поменять смысл, -> ручная проверка.
    if (-not $argsLine) { return $null }
    $outside = ($argsLine -replace '"[^"]*"', '')
    if ($kind -ne 'cmd' -and $outside -match '[\^&|<>]') { return 'в аргументах есть ^ & | < > вне кавычек' }
    if ($kind -eq 'cmd' -and $argsLine -match '\^') { return 'в аргументах cmd есть ^' }
    if (@($argsLine.ToCharArray() | Where-Object { $_ -eq '"' }).Count % 2) { return 'непарные кавычки в аргументах' }
    return $null
}

# ----------------------------------------------------------------------------- launcher

$VbsText = @'
' run-hidden.vbs - runs a .cmd file in a hidden window, waits, and returns its exit code.
Option Explicit
Dim sh, rc
If WScript.Arguments.Count < 1 Then WScript.Quit 87
Set sh = CreateObject("WScript.Shell")
rc = sh.Run("""" & sh.ExpandEnvironmentStrings("%ComSpec%") & """ /c """"" & WScript.Arguments(0) & """""", 0, True)
WScript.Quit rc
'@

function Initialize-Launcher {
    New-Item -ItemType Directory -Force -Path $LauncherDir | Out-Null
    [IO.File]::WriteAllText($VbsPath, $VbsText, [Text.Encoding]::ASCII)
}

function Write-CmdFile([string]$path, [string]$commandLine, [string]$workDir) {
    $lines = New-Object Collections.Generic.List[string]
    $lines.Add('@echo off')
    $lines.Add('rem Generated by Hide-ConsoleWindows.ps1: original command, started hidden by run-hidden.vbs')
    if ($workDir) { $lines.Add('cd /d "' + [Environment]::ExpandEnvironmentVariables($workDir.Trim('"')) + '"') }
    $lines.Add($commandLine)
    $lines.Add('exit /b %ERRORLEVEL%')
    $body = ($lines -join "`r`n") + "`r`n"
    $oem = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
    if ($oem.GetString($oem.GetBytes($body)) -eq $body) {
        [IO.File]::WriteAllBytes($path, $oem.GetBytes($body))
    } else {
        # Символы, которых нет в OEM-кодировке (например, ė в «Miglė») -> UTF-8 + chcp 65001
        $body = "@chcp 65001 >nul`r`n" + $body
        [IO.File]::WriteAllBytes($path, (New-Object Text.UTF8Encoding($false)).GetBytes($body))
    }
}

function New-HiddenCommand([string]$id, [string]$exe, [string]$argsLine, [string]$workDir, [string]$kind) {
    # Создаёт .cmd с исходной командой и возвращает аргументы для wscript.exe.
    $cmdFile = Join-Path $LauncherDir ((Get-SafeName $id) + '.cmd')
    $exeX  = [Environment]::ExpandEnvironmentVariables($exe.Trim().Trim('"')) -replace '%', '%%'
    $argsX = ''
    if ($argsLine) { $argsX = [Environment]::ExpandEnvironmentVariables($argsLine) -replace '%', '%%' }
    $prefix = if ($kind -eq 'batch') { 'call ' } else { '' }
    $line = ($prefix + '"' + $exeX + '" ' + $argsX).TrimEnd()
    Write-CmdFile $cmdFile $line $workDir
    return @{ CmdFile = $cmdFile; WArgs = ('//B //Nologo "' + $VbsPath + '" "' + $cmdFile + '"') }
}

function Test-Launcher {
    Initialize-Launcher
    $t = Join-Path $LauncherDir '_selftest.cmd'
    Write-CmdFile $t 'exit /b 7' $null
    $p = Start-Process -FilePath $WScriptExe -ArgumentList '//B', '//Nologo', "`"$VbsPath`"", "`"$t`"" -Wait -PassThru -WindowStyle Hidden
    Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 7) {
        throw "Самопроверка VBS-обёртки не прошла (код $($p.ExitCode), ожидался 7). Возможно, Windows Script Host отключён. Ничего не изменено."
    }
}

# ----------------------------------------------------------------------------- plan

function Get-FixPlan([string]$id, [string]$exe, [string]$argsLine, [string]$workDir) {
    $resolved = Resolve-Exe $exe $workDir
    $kind = Get-LaunchKind $resolved
    $plan = [ordered]@{ Kind = $kind; Resolved = $resolved; Visible = $true; Action = 'none'; NewExe = $null; NewArgs = $null; Note = '' }

    switch ($kind) {
        'gui'     { $plan.Visible = $false; $plan.Note = 'окна консоли нет' }
        'unknown' { $plan.Visible = $false; $plan.Note = 'не консольный exe (или не найден) - не трогаю' }
        'ps1file' { $plan.Action = 'manual'; $plan.Note = '.ps1 запускается напрямую - проверить вручную, что реально запускается' }
        'python' {
            $leaf = [IO.Path]::GetFileName($resolved).ToLowerInvariant()
            $wName = if ($leaf -eq 'py.exe') { 'pyw.exe' } else { 'pythonw.exe' }
            $wPath = Join-Path ([IO.Path]::GetDirectoryName($resolved)) $wName
            $script = Get-PythonScriptPath (Split-Args $argsLine) $workDir
            if ((Test-Path -LiteralPath $wPath) -and -not (Test-PythonNeedsConsole $script)) {
                $plan.Action = 'pythonw'; $plan.NewExe = $wPath; $plan.NewArgs = $argsLine
                $plan.Note = "python -> $wName"
            } else {
                $why = if (-not (Test-Path -LiteralPath $wPath)) { "$wName не найден рядом" } elseif (-not $script) { 'скрипт не найден (-m/-c?)' } else { 'скрипт пишет в консоль или запускает подпроцессы' }
                $plan.Action = 'wrap'; $plan.Note = "скрытая VBS-обёртка вместо pythonw ($why; pythonw сломал бы вывод или дал бы окна дочерним процессам)"
            }
        }
        'powershell' {
            $a = if ($argsLine) { $argsLine } else { '' }
            $add = @()
            if ($a -notmatch '(?i)(^|\s)-w\w*\s+(hidden|1)\b') { $add += '-WindowStyle Hidden' }
            if ($a -notmatch '(?i)(^|\s)-noni') { $add += '-NonInteractive' }
            $plan.NewArgs = (($add -join ' ') + ' ' + $a).Trim()
            $plan.Action = 'wrap'; $plan.Note = 'PowerShell: ' + $(if ($add) { ($add -join ' ') + ' + ' } else { '' }) + 'скрытая VBS-обёртка'
        }
        default {
            $plan.Action = 'wrap'; $plan.Note = "скрытая VBS-обёртка ($kind)"
        }
    }
    if ($plan.Action -eq 'wrap') {
        $argsForCheck = if ($null -ne $plan.NewArgs) { $plan.NewArgs } else { $argsLine }
        $manual = Test-ManualQuoting $kind $argsForCheck
        if ($manual) { $plan.Action = 'manual'; $plan.Note = "ручная проверка: $manual" }
    }
    [pscustomobject]$plan
}

function Test-Selected([string]$name) {
    foreach ($x in $Exclude) { if ($name -like $x) { return $false } }
    if (-not $Only -or $Only.Count -eq 0) { return $true }
    foreach ($o in $Only) { if ($name -like $o) { return $true } }
    return $false
}

# ----------------------------------------------------------------------------- inventory

function Get-TaskItems {
    $items = @()
    $tasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' }
    foreach ($t in $tasks) {
        $info = $null
        try { $info = $t | Get-ScheduledTaskInfo -ErrorAction Stop } catch { }
        $p = $t.Principal
        $session0 = ("$($p.UserId)" -match '^(SYSTEM|NT AUTHORITY\\.*|LOCAL SERVICE|NETWORK SERVICE|S-1-5-(18|19|20))$') -or
                    ("$($p.LogonType)" -in 'Password', 'S4U', 'ServiceAccount')
        $freq = (@($t.Triggers) | Where-Object { $_ } | ForEach-Object { Format-Trigger $_ }) -join '; '
        if (-not $freq) { $freq = 'без триггера (только вручную / из другой программы)' }
        $full = "$($t.TaskPath)$($t.TaskName)"
        $nActions = @($t.Actions).Count
        $i = 0
        foreach ($a in @($t.Actions)) {
            $i++
            $base = [ordered]@{
                Source = 'Task'; Name = $full; Frequency = $freq; Command = ''
                RunAs = "$($p.UserId) / $($p.LogonType)"; State = "$($t.State)"
                LastRun = $(if ($info) { $info.LastRunTime } else { $null }); LastResult = $(if ($info) { Format-Result $info.LastTaskResult } else { '' })
                Visible = $false; Plan = 'none'; Note = ''; _task = $t; _index = $i; _plan = $null
            }
            if ($a.CimClass.CimClassName -ne 'MSFT_TaskExecAction') {
                $base.Command = "($($a.CimClass.CimClassName))"; $base.Note = 'не exe-действие'
                $items += [pscustomobject]$base
                continue
            }
            $plan = Get-FixPlan "task$full#$i" $a.Execute $a.Arguments $a.WorkingDirectory
            $note = $plan.Note
            $action = $plan.Action
            if ($session0 -and $plan.Visible) { $action = 'none'; $note = 'работает в сеансе 0 (SYSTEM / «для всех пользователей») - окна не видно' }
            elseif ($plan.Visible) { $note += '; «для всех пользователей» не включаю (нужен пароль, а S4U без сетевых учётных данных)' }
            if ("$($t.State)" -eq 'Disabled') { $action = 'none'; $note = 'задача отключена - не трогаю' }
            if ($nActions -gt 1 -and $action -ne 'none') { $note += " [действие $i из $nActions]" }
            $base.Command = (('"' + $a.Execute + '" ' + $a.Arguments).Trim())
            $base.Visible = ($plan.Visible -and -not $session0)
            $base.Plan = $action; $base.Note = $note; $base._plan = $plan
            $items += [pscustomobject]$base
        }
    }
    $items
}

function Split-CommandLine([string]$cmdLine) {
    # "C:\a b\x.exe" args  |  C:\x.exe args
    $c = $cmdLine.Trim()
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -lt 0) { return @($c.Trim('"'), '') }
        return @($c.Substring(1, $end - 1), $c.Substring($end + 1).Trim())
    }
    # без кавычек: самый длинный префикс, который является существующим файлом
    $parts = $c -split ' '
    for ($n = $parts.Count; $n -ge 1; $n--) {
        $cand = [Environment]::ExpandEnvironmentVariables(($parts[0..($n - 1)] -join ' '))
        if (Test-Path -LiteralPath $cand -PathType Leaf) { return @(($parts[0..($n - 1)] -join ' '), (($parts | Select-Object -Skip $n) -join ' ')) }
    }
    return @($parts[0], (($parts | Select-Object -Skip 1) -join ' '))
}

function Get-RunKeyItems {
    $items = @()
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($k in $keys) {
        if (-not (Test-Path $k)) { continue }
        $props = Get-ItemProperty -Path $k
        foreach ($pr in $props.PSObject.Properties) {
            if ($pr.Name -like 'PS*') { continue }
            $val = [string]$pr.Value
            $exe, $arg = Split-CommandLine $val
            $plan = Get-FixPlan "run$k\$($pr.Name)" $exe $arg $null
            $action = $plan.Action
            $note = $plan.Note
            $hive = $k.Substring(0, 4)
            $approvedKey = if ($k -like '*WOW6432Node*') { "${hive}:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32" } else { "${hive}:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" }
            try {
                $ap = (Get-ItemProperty -Path $approvedKey -Name $pr.Name -ErrorAction Stop).($pr.Name)
                if ($ap -and ($ap[0] -band 1)) { $action = 'none'; $note = 'отключено в автозагрузке (Диспетчер задач) - не трогаю' }
            } catch { }
            if ($k -like '*RunOnce') { if ($action -ne 'none') { $action = 'manual' }; $note += '; RunOnce - одноразовый, не меняю' }
            $items += [pscustomobject]@{ Source = 'Run'; Name = "$k\$($pr.Name)"; Frequency = 'при входе в систему'; Command = $val; RunAs = $(if ($k -like 'HKCU*') { $env:USERNAME } else { 'все пользователи' }); State = ''; LastRun = $null; LastResult = ''; Visible = $plan.Visible; Plan = $action; Note = $note; _key = $k; _value = $pr.Name; _plan = $plan }
        }
    }
    $items
}

function Get-StartupItems {
    $items = @()
    $sh = New-Object -ComObject WScript.Shell
    $userStartup = [Environment]::GetFolderPath('Startup')
    foreach ($dir in @($userStartup, [Environment]::GetFolderPath('CommonStartup'))) {
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue) {
            if ($f.Name -eq 'desktop.ini') { continue }
            $exe = $f.FullName; $arg = ''; $wd = $null
            if ($f.Extension -eq '.lnk') {
                $lnk = $sh.CreateShortcut($f.FullName)
                $exe = $lnk.TargetPath; $arg = $lnk.Arguments; $wd = $lnk.WorkingDirectory
                if (-not $exe) { continue }
            }
            $plan = Get-FixPlan "startup$($f.FullName)" $exe $arg $wd
            $action = $plan.Action
            if ($f.Extension -ne '.lnk' -and $action -eq 'pythonw') { $action = 'wrap' }
            $items += [pscustomobject]@{ Source = 'Startup'; Name = $f.FullName; Frequency = 'при входе в систему'; Command = (('"' + $exe + '" ' + $arg).Trim()); RunAs = $(if ($dir -eq $userStartup) { $env:USERNAME } else { 'все пользователи' }); State = ''; LastRun = $null; LastResult = ''; Visible = $plan.Visible; Plan = $action; Note = $plan.Note; _file = $f; _plan = $plan }
        }
    }
    $items
}

function Get-ServiceItems {
    $items = @()
    $pattern = '(?i)cmd\.exe|powershell|pwsh|python|node\.exe|\.bat\b|\.cmd\b|\.ps1\b|nssm|winsw|actions\.runner|Runner\.Listener|RunnerService'
    foreach ($s in Get-CimInstance Win32_Service) {
        if (-not $s.PathName -or $s.PathName -notmatch $pattern) { continue }
        $items += [pscustomobject]@{ Source = 'Service'; Name = "$($s.Name) ($($s.DisplayName))"; Frequency = "служба, запуск: $($s.StartMode)"; Command = $s.PathName; RunAs = $s.StartName; State = $s.State; LastRun = $null; LastResult = ''; Visible = $false; Plan = 'none'; Note = 'служба работает в сеансе 0 - окон не показывает; не трогаю' }
    }
    $items
}

function Show-Items($items) {
    $view = $items | Select-Object Source, Name, Frequency, Command, RunAs, State, LastRun, LastResult, Visible, Plan, Note
    $csv = Join-Path $BackupDir "audit-$Stamp.csv"
    $view | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    foreach ($grp in ($view | Group-Object Source)) {
        Write-Host "`n=== $($grp.Name) ($($grp.Count)) ===" -ForegroundColor Cyan
        foreach ($r in $grp.Group) {
            $color = if ($r.Plan -in 'wrap', 'pythonw') { 'Yellow' } elseif ($r.Plan -eq 'manual') { 'Magenta' } else { 'Gray' }
            Write-Host ("- {0}" -f $r.Name) -ForegroundColor $color
            Write-Host ("    как часто : {0}" -f $r.Frequency)
            Write-Host ("    запускает : {0}" -f $r.Command)
            Write-Host ("    от имени  : {0}   состояние: {1}" -f $r.RunAs, $r.State)
            if ($r.LastRun -or $r.LastResult) { Write-Host ("    последний : {0}  результат {1}" -f $r.LastRun, $r.LastResult) }
            Write-Host ("    окно видно: {0}   план: {1}  {2}" -f $(if ($r.Visible) { 'ДА' } else { 'нет' }), $r.Plan, $r.Note)
        }
    }
    $todo = @($view | Where-Object { $_.Plan -in 'wrap', 'pythonw' }).Count
    $man  = @($view | Where-Object { $_.Plan -eq 'manual' }).Count
    Write-Host "`nК изменению: $todo, ручная проверка: $man. Полный список: $csv" -ForegroundColor Green
}

# ----------------------------------------------------------------------------- change log

function Read-ChangeLog {
    if (Test-Path -LiteralPath $ChangeLog) {
        $raw = Get-Content -LiteralPath $ChangeLog -Raw -Encoding UTF8
        if ($raw) { return @($raw | ConvertFrom-Json) }
    }
    return @()
}
function Add-ChangeLog($entry) {
    $all = @(Read-ChangeLog) + @([pscustomobject]$entry)
    ConvertTo-Json -InputObject $all -Depth 5 | Set-Content -LiteralPath $ChangeLog -Encoding UTF8
}

# ----------------------------------------------------------------------------- apply

function Invoke-ApplyTask($group) {
    $t = $group[0]._task
    $full = "$($t.TaskPath)$($t.TaskName)"
    $bk = Join-Path $BackupDir ("task-" + (Get-SafeName $full) + "-$Stamp.xml")
    Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath | Out-File -LiteralPath $bk -Encoding Unicode
    if (-not (Test-Path -LiteralPath $bk) -or (Get-Item -LiteralPath $bk).Length -lt 100) { throw "бэкап $bk не создан - задачу не трогаю" }

    $newActions = @()
    $changes = @()
    $i = 0
    foreach ($a in @($t.Actions)) {
        $i++
        $it = $group | Where-Object { $_._index -eq $i } | Select-Object -First 1
        if (-not $it) { $newActions += $a; continue }
        $plan = $it._plan
        $wd = $a.WorkingDirectory
        if ($plan.Action -eq 'pythonw') {
            $na = if ($plan.NewArgs) { New-ScheduledTaskAction -Execute $plan.NewExe -Argument $plan.NewArgs } else { New-ScheduledTaskAction -Execute $plan.NewExe }
            $changes += "python -> $($plan.NewExe)"
        } else {
            $argsLine = if ($null -ne $plan.NewArgs) { $plan.NewArgs } else { $a.Arguments }
            $h = New-HiddenCommand "task$full#$i" $a.Execute $argsLine $wd $plan.Kind
            $na = New-ScheduledTaskAction -Execute $WScriptExe -Argument $h.WArgs
            $changes += "$($plan.Note) -> $($h.CmdFile)"
        }
        if ($wd) { $na.WorkingDirectory = $wd }
        $newActions += $na
    }
    Set-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Action $newActions | Out-Null
    Add-ChangeLog @{ Kind = 'Task'; Name = $full; TaskName = $t.TaskName; TaskPath = $t.TaskPath; Backup = $bk; ChangedAt = (Get-Date).ToString('o'); Change = ($changes -join ' | ') }
    Write-Host "  [OK] $full : $($changes -join ' | ')" -ForegroundColor Green
}

function Invoke-ApplyRun($it) {
    $bk = Join-Path $BackupDir ("run-" + (Get-SafeName $it.Name) + "-$Stamp.reg")
    $regPath = ($it._key -replace '^HKCU:', 'HKCU' -replace '^HKLM:', 'HKLM')
    & reg.exe export $regPath $bk /y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "reg export $regPath не удался - не трогаю" }
    $plan = $it._plan
    if ($plan.Action -eq 'pythonw') {
        $new = ('"' + $plan.NewExe + '" ' + $plan.NewArgs).Trim()
    } else {
        $exe, $arg = Split-CommandLine $it.Command
        $argsLine = if ($null -ne $plan.NewArgs) { $plan.NewArgs } else { $arg }
        $h = New-HiddenCommand "run$($it.Name)" $exe $argsLine $null $plan.Kind
        $new = '"' + $WScriptExe + '" ' + $h.WArgs
    }
    Set-ItemProperty -Path $it._key -Name $it._value -Value $new
    Add-ChangeLog @{ Kind = 'Run'; Name = $it.Name; Key = $it._key; Value = $it._value; OldData = $it.Command; Backup = $bk; ChangedAt = (Get-Date).ToString('o'); Change = $new }
    Write-Host "  [OK] $($it.Name) -> $new" -ForegroundColor Green
}

function Invoke-ApplyStartup($it) {
    $f = $it._file
    $bkDir = Join-Path $BackupDir 'startup'
    New-Item -ItemType Directory -Force -Path $bkDir | Out-Null
    $bk = Join-Path $bkDir ("$Stamp-" + $f.Name)
    Copy-Item -LiteralPath $f.FullName -Destination $bk -Force
    $plan = $it._plan
    $sh = New-Object -ComObject WScript.Shell
    if ($f.Extension -eq '.lnk') {
        $lnk = $sh.CreateShortcut($f.FullName)
        if ($plan.Action -eq 'pythonw') {
            $lnk.TargetPath = $plan.NewExe
        } else {
            $argsLine = if ($null -ne $plan.NewArgs) { $plan.NewArgs } else { $lnk.Arguments }
            $h = New-HiddenCommand "startup$($f.FullName)" $lnk.TargetPath $argsLine $lnk.WorkingDirectory $plan.Kind
            $lnk.TargetPath = $WScriptExe
            $lnk.Arguments = $h.WArgs
        }
        $lnk.WindowStyle = 7
        $lnk.Save()
        Add-ChangeLog @{ Kind = 'StartupLnk'; Name = $f.FullName; Backup = $bk; ChangedAt = (Get-Date).ToString('o'); Change = "$($lnk.TargetPath) $($lnk.Arguments)" }
    } else {
        # .bat/.cmd/.py прямо в папке автозагрузки: переносим в LauncherDir\startup, вместо него - ярлык на скрытый запуск
        $liveDir = Join-Path $LauncherDir 'startup'
        New-Item -ItemType Directory -Force -Path $liveDir | Out-Null
        $moved = Join-Path $liveDir $f.Name
        $origDir = $f.DirectoryName
        Move-Item -LiteralPath $f.FullName -Destination $moved -Force
        $h = New-HiddenCommand "startup$($f.FullName)" $moved '' $origDir $plan.Kind
        $lnkPath = Join-Path $origDir ($f.BaseName + ' (hidden).lnk')
        $lnk = $sh.CreateShortcut($lnkPath)
        $lnk.TargetPath = $WScriptExe; $lnk.Arguments = $h.WArgs; $lnk.WindowStyle = 7; $lnk.WorkingDirectory = $origDir
        $lnk.Save()
        Add-ChangeLog @{ Kind = 'StartupFile'; Name = $f.FullName; Moved = $moved; NewLnk = $lnkPath; Backup = $bk; ChangedAt = (Get-Date).ToString('o'); Change = "перенесён в $moved, ярлык $lnkPath" }
    }
    Write-Host "  [OK] $($f.FullName)" -ForegroundColor Green
}

# ----------------------------------------------------------------------------- verify / rollback

function Invoke-Verify([switch]$Start) {
    $log = @(Read-ChangeLog)
    if (-not $log.Count) { Write-Host "Журнал изменений пуст ($ChangeLog)."; return }
    $last = [ordered]@{}
    foreach ($e in $log) { $last[$e.Name] = $e }
    $rows = @()
    foreach ($e in @($last.Values)) {
        if ($e.Kind -ne 'Task') {
            $rows += [pscustomobject]@{ Name = $e.Name; Kind = $e.Kind; ChangedAt = $e.ChangedAt; LastRun = ''; LastTaskResult = '-'; Status = 'проверить после следующего входа в систему (окна быть не должно)' }
            continue
        }
        $t = Get-ScheduledTask -TaskName $e.TaskName -TaskPath $e.TaskPath -ErrorAction SilentlyContinue
        if (-not $t) { $rows += [pscustomobject]@{ Name = $e.Name; Kind = 'Task'; ChangedAt = $e.ChangedAt; LastRun = ''; LastTaskResult = ''; Status = 'ОШИБКА: задача не найдена' }; continue }
        if ($Start -and "$($t.State)" -eq 'Ready') {
            Start-ScheduledTask -TaskName $e.TaskName -TaskPath $e.TaskPath
            $deadline = (Get-Date).AddSeconds(120)
            Start-Sleep -Seconds 2
            while ((Get-Date) -lt $deadline -and "$((Get-ScheduledTask -TaskName $e.TaskName -TaskPath $e.TaskPath).State)" -eq 'Running') { Start-Sleep -Seconds 2 }
        }
        $t = Get-ScheduledTask -TaskName $e.TaskName -TaskPath $e.TaskPath
        $info = Get-ScheduledTaskInfo -TaskName $e.TaskName -TaskPath $e.TaskPath
        $changed = [datetime]::Parse($e.ChangedAt)
        $status = if ($info.LastRunTime -lt $changed) {
            if ("$($t.State)" -eq 'Running') { 'работает экземпляр, запущенный до изменения - новое вступит при следующем запуске' } else { 'ещё не запускалась после изменения' }
        } elseif ($info.LastTaskResult -eq 0) { 'OK' }
        elseif ($info.LastTaskResult -eq 267009) { 'выполняется (долгоживущая задача)' }
        else { 'ОШИБКА - откат: -Mode Rollback' }
        $rows += [pscustomobject]@{ Name = $e.Name; Kind = 'Task'; ChangedAt = $changed; LastRun = $info.LastRunTime; LastTaskResult = (Format-Result $info.LastTaskResult); Status = $status }
    }
    $rows | Sort-Object Kind, Name | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Host
    $rows | Export-Csv -LiteralPath (Join-Path $BackupDir "verify-$Stamp.csv") -NoTypeInformation -Encoding UTF8
}

function Invoke-Rollback {
    $log = @(Read-ChangeLog)
    if (-not $log.Count) { Write-Host 'Откатывать нечего.'; return }
    # самый первый бэкап каждого объекта = исходное состояние
    $first = [ordered]@{}
    foreach ($e in $log) { if (-not $first.Contains($e.Name)) { $first[$e.Name] = $e } }
    $entries = @($first.Values)
    [array]::Reverse($entries)
    foreach ($e in $entries) {
        try {
            switch ($e.Kind) {
                'Task' {
                    $xml = Get-Content -LiteralPath $e.Backup -Raw
                    Register-ScheduledTask -Xml $xml -TaskName $e.TaskName -TaskPath $e.TaskPath -Force | Out-Null
                }
                'Run' { & reg.exe import $e.Backup 2>&1 | Out-Null; if ($LASTEXITCODE) { throw 'reg import не удался' } }
                'StartupLnk' { Copy-Item -LiteralPath $e.Backup -Destination $e.Name -Force }
                'StartupFile' {
                    if (Test-Path -LiteralPath $e.Moved) { Move-Item -LiteralPath $e.Moved -Destination $e.Name -Force } else { Copy-Item -LiteralPath $e.Backup -Destination $e.Name -Force }
                    Remove-Item -LiteralPath $e.NewLnk -Force -ErrorAction SilentlyContinue
                }
            }
            Write-Host "  [откат] $($e.Name)" -ForegroundColor Green
        } catch { Write-Host "  [ОШИБКА отката] $($e.Name): $_" -ForegroundColor Red }
    }
    Move-Item -LiteralPath $ChangeLog -Destination (Join-Path $BackupDir "changes-rolledback-$Stamp.json") -Force
}

# ----------------------------------------------------------------------------- watch

function Invoke-Watch {
    if (-not (Test-Admin)) { throw 'Watch требует запуска от администратора.' }
    $names = $ConsoleNames + @('conhost.exe')
    $out = Join-Path $BackupDir "watch-$Stamp.csv"
    Write-Host "Наблюдаю $Minutes мин. за запуском консольных процессов в сеансе пользователя... (лог: $out)"
    Register-CimIndicationEvent -Query 'SELECT * FROM Win32_ProcessStartTrace' -SourceIdentifier HideConsoleWatch | Out-Null
    $rows = @()
    try {
        $end = (Get-Date).AddMinutes($Minutes)
        while ((Get-Date) -lt $end) {
            $ev = Wait-Event -SourceIdentifier HideConsoleWatch -Timeout 5
            if (-not $ev) { continue }
            Remove-Event -EventIdentifier $ev.EventIdentifier
            $n = $ev.SourceEventArgs.NewEvent
            if ($n.SessionID -eq 0) { continue }
            if ($n.ProcessName.ToLowerInvariant() -notin $names) { continue }
            $p  = Get-CimInstance Win32_Process -Filter "ProcessId=$($n.ProcessID)" -ErrorAction SilentlyContinue
            $pp = Get-CimInstance Win32_Process -Filter "ProcessId=$($n.ParentProcessID)" -ErrorAction SilentlyContinue
            if ($n.ProcessName -eq 'conhost.exe' -and $pp -and $pp.Name.ToLowerInvariant() -in $names) { continue }
            $row = [pscustomobject]@{ Time = Get-Date; Process = $n.ProcessName; CommandLine = $(if ($p) { $p.CommandLine } else { '(уже завершился)' }); Parent = $(if ($pp) { $pp.Name } else { "pid $($n.ParentProcessID)" }); ParentCommandLine = $(if ($pp) { $pp.CommandLine } else { '' }) }
            $rows += $row
            Write-Host ("{0:HH:mm:ss} {1}  <- {2}`n    {3}`n    родитель: {4}" -f $row.Time, $row.Process, $row.Parent, $row.CommandLine, $row.ParentCommandLine) -ForegroundColor Yellow
        }
    } finally {
        Unregister-Event -SourceIdentifier HideConsoleWatch -ErrorAction SilentlyContinue
        $rows | Export-Csv -LiteralPath $out -NoTypeInformation -Encoding UTF8
    }
    Write-Host "Готово. Поймано запусков: $($rows.Count). Лог: $out"
}

# ----------------------------------------------------------------------------- main

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$transcript = Join-Path $BackupDir "log-$Mode-$Stamp.txt"
try { Start-Transcript -LiteralPath $transcript -Force | Out-Null } catch { }

try {
    if ($env:USERNAME -ne 'itshnik') {
        Write-Warning "Скрипт запущен от '$env:USERNAME', а не от itshnik: HKCU и личная папка автозагрузки будут ЭТОГО пользователя."
    }
    switch ($Mode) {
        'Verify'   { Invoke-Verify -Start:$RunNow }
        'Rollback' { if (-not (Test-Admin)) { throw 'Rollback запускайте от администратора.' }; Invoke-Rollback }
        'Watch'    { Invoke-Watch }
        default {
            Write-Host 'Сбор: Планировщик, Run (HKCU/HKLM), папки автозагрузки, службы...' -ForegroundColor Cyan
            $items = @(Get-TaskItems) + @(Get-RunKeyItems) + @(Get-StartupItems) + @(Get-ServiceItems)
            Show-Items $items
            if ($Mode -eq 'Apply') {
                if (-not (Test-Admin)) { throw 'Apply запускайте в PowerShell «от имени администратора» (под itshnik).' }
                Write-Host "`nСамопроверка скрытой обёртки..." -ForegroundColor Cyan
                Test-Launcher
                $sel = @($items | Where-Object { $_.Plan -in 'wrap', 'pythonw' -and (Test-Selected $_.Name) })
                Write-Host "Применяю к $($sel.Count) источникам. Бэкапы: $BackupDir" -ForegroundColor Cyan
                foreach ($g in @($sel | Where-Object { $_.Source -eq 'Task' } | Group-Object Name)) {
                    try { Invoke-ApplyTask @($g.Group) } catch { Write-Host "  [ПРОПУЩЕНО] $($g.Name): $_" -ForegroundColor Red }
                }
                foreach ($it in @($sel | Where-Object { $_.Source -eq 'Run' })) {
                    try { Invoke-ApplyRun $it } catch { Write-Host "  [ПРОПУЩЕНО] $($it.Name): $_" -ForegroundColor Red }
                }
                foreach ($it in @($sel | Where-Object { $_.Source -eq 'Startup' })) {
                    try { Invoke-ApplyStartup $it } catch { Write-Host "  [ПРОПУЩЕНО] $($it.Name): $_" -ForegroundColor Red }
                }
                Write-Host "`nПроверка результата:" -ForegroundColor Cyan
                Invoke-Verify -Start:$RunNow
                if (-not $RunNow) { Write-Host 'Задачи принудительно не запускались. После их обычного запуска выполните: -Mode Verify' -ForegroundColor Cyan }
            } else {
                Write-Host "`nЭто был только аудит, ничего не изменено. Для применения: -Mode Apply" -ForegroundColor Cyan
            }
        }
    }
} finally {
    try { Stop-Transcript | Out-Null } catch { }
}
