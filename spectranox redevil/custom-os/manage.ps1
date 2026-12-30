<#
.SYNOPSIS
    Manage the Spectranox Custom Kali OS Docker stack, DeepSeek-R1 tiers, and ISO builder.
.EXAMPLE
    .\manage.ps1 up
    .\manage.ps1 pull-models 1.5b
    .\manage.ps1 pull-models all
    .\manage.ps1 ai use 7b
    .\manage.ps1 ai chat
    .\manage.ps1 shell
    .\manage.ps1 verify
    .\manage.ps1 build-iso
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet("up", "down", "status", "shell", "shell-root", "pull-models", "ai", "rag", "browser-ai", "spectranox", "customize", "studio", "generate-dataset", "train-ai", "build-model", "patch-iso", "patch-home-ui", "patch-packages", "bake-os", "install-parrot-tools", "verify", "verify-parrot", "build-iso", "guard", "control", "panel", "admin-center", "start-os", "stop-os", "logs", "help")]
    [string]$Command = "help",

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$RestArgs
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$EnvFile = Join-Path $ScriptDir "os-config.env"
$ComposeFile = Join-Path $ScriptDir "docker-compose.yml"

function Get-ConfigValue([string]$Key, [string]$Default) {
    if (Test-Path $EnvFile) {
        foreach ($line in Get-Content $EnvFile) {
            if ($line -match "^\s*$([regex]::Escape($Key))=(.+)$") {
                return $Matches[1].Trim().Trim('"').Trim("'")
            }
        }
    }
    return $Default
}

function Ensure-StorageDirs {
    $buildRoot = (Get-ConfigValue "BUILD_ROOT" "C:/SpectranoxOS-Build").Replace("/", "\")
    $modelsDir = (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\")
    New-Item -ItemType Directory -Force -Path $buildRoot, (Join-Path $buildRoot "output"), (Join-Path $buildRoot "artifacts"), $modelsDir, (Join-Path $modelsDir "knowledge\docs"), (Join-Path $modelsDir "knowledge\workflows") | Out-Null
}

function Ensure-DockerRunning {
    docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Docker Desktop is not running. Please open Docker Desktop and re-run this command." -ForegroundColor Yellow
        exit 1
    }
}

Push-Location $ScriptDir
try {
    switch ($Command) {
        "up" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            docker compose --env-file $EnvFile -f $ComposeFile up -d --build
        }
        "down" {
            Ensure-DockerRunning
            docker compose --env-file $EnvFile -f $ComposeFile down
        }
        "status" {
            Ensure-DockerRunning
            docker compose --env-file $EnvFile -f $ComposeFile ps
            Write-Host ""
            docker exec spectranox-kali-builder deepseek-ctl status
            Write-Host ""
            docker exec spectranox-kali-builder deepseek-ctl list
        }
        "shell" {
            Ensure-DockerRunning
            docker exec -it -u spectranox -w /home/spectranox spectranox-kali-builder zsh
        }
        "shell-root" {
            Ensure-DockerRunning
            docker exec -it spectranox-kali-builder bash
        }
        "pull-models" {
            Ensure-DockerRunning
            $tier = if ($RestArgs.Count -gt 0) { $RestArgs[0] } else { "7b" }
            if ([Console]::IsInputRedirected) {
                docker exec spectranox-kali-builder deepseek-ctl pull $tier
            } else {
                docker exec -it spectranox-kali-builder deepseek-ctl pull $tier
            }
        }
        "ai" {
            Ensure-DockerRunning
            if ($RestArgs.Count -eq 0) { $RestArgs = @("status") }
            if ([Console]::IsInputRedirected -or ($RestArgs[0] -ne "chat")) {
                docker exec spectranox-kali-builder deepseek-ctl @RestArgs
            } else {
                docker exec -it spectranox-kali-builder deepseek-ctl @RestArgs
            }
        }
        "rag" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            if ($RestArgs.Count -eq 0) { $RestArgs = @("list") }
            if ([Console]::IsInputRedirected -or ($RestArgs[0] -ne "chat")) {
                docker exec spectranox-kali-builder python3 /workspace/llm/spectranox-rag.py @RestArgs
            } else {
                docker exec -it spectranox-kali-builder python3 /workspace/llm/spectranox-rag.py @RestArgs
            }
        }
        "browser-ai" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            if ($RestArgs.Count -eq 0) { $RestArgs = @("chat") }
            $py = (Get-Command python,python3,py -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            if (-not $py) {
                Write-Error "Python 3 is required on Windows host to launch & bridge Spectranox Redevil."
                exit 1
            }
            $env:OLLAMA_HOST = "http://127.0.0.1:11434"
            $env:SPECTRANOX_KNOWLEDGE_DIR = (Join-Path (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\") "knowledge")
            & $py (Join-Path $ScriptDir "llm\spectranox-browser-ai.py") @RestArgs
        }
        "spectranox" {
            Ensure-StorageDirs
            $py = (Get-Command python,python3,py -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            if (-not $py) {
                Write-Error "Python 3 is required on Windows host to run Spectranox Security AI CLI."
                exit 1
            }
            $env:OLLAMA_HOST = "http://127.0.0.1:11434"
            $env:SPECTRANOX_KNOWLEDGE_DIR = (Join-Path (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\") "knowledge")
            & $py (Join-Path $ScriptDir "llm\spectranox-cli.py") @RestArgs
        }
        "customize" {
            Ensure-StorageDirs
            $py = (Get-Command python,python3,py -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            $env:SPECTRANOX_KNOWLEDGE_DIR = (Join-Path (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\") "knowledge")
            & $py (Join-Path $ScriptDir "llm\spectranox-cli.py") customize @RestArgs
        }
        "studio" {
            Ensure-StorageDirs
            $py = (Get-Command python,python3,py -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            $env:SPECTRANOX_KNOWLEDGE_DIR = (Join-Path (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\") "knowledge")
            & $py (Join-Path $ScriptDir "llm\spectranox-studio.py") @RestArgs
        }
        "generate-dataset" {
            Ensure-StorageDirs
            $py = (Get-Command python,python3,py -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            $env:SPECTRANOX_KNOWLEDGE_DIR = (Join-Path (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\") "knowledge")
            & $py (Join-Path $ScriptDir "llm\generate-spectranox-dataset.py") @RestArgs
        }
        "train-ai" {
            Ensure-StorageDirs
            $modelsRoot = (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\")
            $venvPy = Join-Path $modelsRoot "trainer-venv\Scripts\python.exe"
            $env:SPECTRANOX_KNOWLEDGE_DIR = Join-Path $modelsRoot "knowledge"
            $env:HF_HOME = Join-Path $modelsRoot "hf-cache"
            if (Test-Path $venvPy) {
                Write-Host "[spectranox] Running native Windows RTX 3050 GPU LoRA Trainer ($venvPy)..." -ForegroundColor Green
                & $venvPy (Join-Path $ScriptDir "llm\train-spectranox-security-ai.py") @RestArgs
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            } else {
                Ensure-DockerRunning
                Write-Host "[spectranox] Building/starting Docker RTX 3050 GPU QLoRA Trainer for Spectranox Security AI..." -ForegroundColor Green
                docker compose --env-file $EnvFile -f $ComposeFile --profile train build trainer
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
                docker compose --env-file $EnvFile -f $ComposeFile --profile train run --rm trainer python3 /workspace/llm/train-spectranox-security-ai.py @RestArgs
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            }
            docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "[spectranox] Importing trained Spectranox Security AI GGUF into Ollama & verifying identity..." -ForegroundColor Green
                $py = (Get-Command python,python3,py -ErrorAction SilentlyContinue | Select-Object -First 1).Source
                $env:OLLAMA_HOST = "http://127.0.0.1:11434"
                & $py (Join-Path $ScriptDir "llm\build-spectranox-model.py") --remove-deepseek-aliases --verify
            } else {
                Write-Host "[spectranox] Trained GGUF is ready! Start Docker Desktop and run '.\manage.ps1 up' then '.\manage.ps1 build-model' to load it into Ollama." -ForegroundColor Yellow
            }
        }
        "build-model" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            $py = (Get-Command python,python3,py -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            $env:OLLAMA_HOST = "http://127.0.0.1:11434"
            $env:SPECTRANOX_KNOWLEDGE_DIR = (Join-Path (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\") "knowledge")
            if ($RestArgs.Count -eq 0) { $RestArgs = @("--remove-deepseek-aliases", "--verify") }
            & $py (Join-Path $ScriptDir "llm\build-spectranox-model.py") @RestArgs
        }
        "patch-iso" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            docker exec -it spectranox-kali-builder bash /workspace/live-build/scripts/patch-iso-terminal-ai.sh
        }
        "patch-home-ui" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            docker exec spectranox-kali-builder bash /workspace/live-build/scripts/patch-iso-home-ui.sh
        }
        "patch-packages" {
            # Installs what live-build/package-lists names (tier list, Parrot list, the packs of
            # OS_PACKS) into the existing ISO, rebuilds its initramfs, signs it. About 45 minutes.
            Ensure-DockerRunning
            Ensure-StorageDirs
            docker exec spectranox-kali-builder bash /workspace/live-build/scripts/patch-iso-packages.sh
        }
        "bake-os" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            Write-Host "[bake-os] 1/4 Ensuring Ollama GPU & Kali Builder containers are running..." -ForegroundColor Green
            docker compose --env-file $EnvFile -f $ComposeFile up -d
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "[bake-os] 2/4 Installing latest sudo spectranox CLI inside kali-builder container..." -ForegroundColor Green
            docker exec spectranox-kali-builder bash /workspace/live-build/scripts/sync-container-tools.sh
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "[bake-os] 3/4 Importing RTX 3050 trained Spectranox Security AI GGUF into Ollama & verifying..." -ForegroundColor Green
            $py = (Get-Command python,python3,py -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            $env:OLLAMA_HOST = "http://127.0.0.1:11434"
            $env:SPECTRANOX_KNOWLEDGE_DIR = (Join-Path (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\") "knowledge")
            & $py (Join-Path $ScriptDir "llm\build-spectranox-model.py") --remove-deepseek-aliases --verify
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "[bake-os] 4/4 Baking sudo spectranox & Spectranox Security AI menu into Spectranox OS ISO..." -ForegroundColor Green
            docker exec spectranox-kali-builder bash /workspace/live-build/scripts/patch-iso-terminal-ai.sh
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            Write-Host "[bake-os] DONE! Spectranox Security AI + sudo spectranox are live in Ollama, Docker & your bootable ISO!" -ForegroundColor Green
        }
        "install-parrot-tools" {
            Ensure-DockerRunning
            $profile = if ($RestArgs.Count -gt 0) { $RestArgs[0] } else { "core" }
            docker exec spectranox-kali-builder bash /workspace/live-build/scripts/install-parrot-tools.sh $profile
        }
        "verify" {
            Ensure-DockerRunning
            docker exec spectranox-kali-builder verify-os-builder
        }
        "verify-parrot" {
            Ensure-DockerRunning
            docker exec spectranox-kali-builder bash /workspace/live-build/scripts/verify-parrot-tools.sh
        }
        "build-iso" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            docker exec -it spectranox-kali-builder build-custom-os
        }
        "guard" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            $sub = if ($RestArgs.Count -gt 0) { $RestArgs[0] } else { "help" }
            $rest = @(); if ($RestArgs.Count -gt 1) { $rest = $RestArgs[1..($RestArgs.Count - 1)] }
            $iso = "/build/output/spectranox-1.0-amd64.iso"
            $sec = "/workspace/live-build/security"
            switch ($sub) {
                "new-license"     { docker exec spectranox-kali-builder python3 "$sec/new-license.py" new @rest }
                "revoke"          { docker exec spectranox-kali-builder python3 "$sec/new-license.py" revoke @rest }
                "unrevoke"        { docker exec spectranox-kali-builder python3 "$sec/new-license.py" unrevoke @rest }
                "licenses"        { docker exec spectranox-kali-builder python3 "$sec/new-license.py" list }
                "export-licenses" { docker exec spectranox-kali-builder python3 "$sec/new-license.py" export }
                "fingerprint"     { docker exec spectranox-kali-builder cat /build/keys/guard-public.fingerprint }
                "verify-iso"      { docker exec spectranox-kali-builder bash "$sec/verify-iso-signature.sh" $iso @rest }
                "sign-iso"        { docker exec spectranox-kali-builder bash "$sec/sign-iso.sh" $iso /build/keys }
                "bake"            { docker exec spectranox-kali-builder bash "$sec/apply-guard-to-iso.sh" $iso /build/keys }
                "publish-update" {
                    if ($rest.Count -lt 2) {
                        Write-Host "usage: .\manage.ps1 guard publish-update <payloadDir> <version> [channel]"
                    } else {
                        $chan = if ($rest.Count -gt 2) { $rest[2] } else { "stable" }
                        docker exec spectranox-kali-builder bash "$sec/build-update-bundle.sh" $rest[0] $rest[1] /build/keys $chan /build/updates
                    }
                }
                default {
                    Write-Host @"
Spectranox Guard: licenses, image signing, tamper checks and remote updates
  .\manage.ps1 guard new-license [N] [--label TEXT] [--expires YYYY-MM-DD]   Issue N license keys
  .\manage.ps1 guard revoke <KEY> [--reason TEXT]    Revoke a key        (unrevoke undoes it)
  .\manage.ps1 guard licenses                         List every key
  .\manage.ps1 guard export-licenses                  Write the file to import at spectranox/licenses in Firebase
  .\manage.ps1 guard bake                             Put the guard into the built ISO and sign it
  .\manage.ps1 guard verify-iso                       Check that the built ISO is genuine and intact
  .\manage.ps1 guard fingerprint                      Print the vendor key fingerprint to publish to students
  .\manage.ps1 guard publish-update <DIR> <VERSION>   Build and sign an update bundle from a payload folder
Keys, the license ledger and exports are in C:\SpectranoxOS-Build\keys. Back up guard-private.pem.
Settings (activation server, update server, modes) are in live-build\security\guard.json.
"@
                }
            }
        }
        "control" {
            Ensure-DockerRunning
            Ensure-StorageDirs
            # The vendor console: signs and publishes config, model catalog and releases, and manages
            # licenses, credits, notices and target policies in the database. Run it with no arguments
            # for the list of commands. Manual: live-build\security\CONTROL-PLANE.md
            docker exec spectranox-kali-builder python3 /workspace/live-build/security/spectranox-admin.py @RestArgs
        }
        "panel" {
            Ensure-DockerRunning
            # The admin panel: a web page on this PC (http://127.0.0.1:8765) that drives the vendor
            # console above. It stays open until this window is closed or Ctrl+C is pressed.
            # Manual: live-build\security\CONTROL-PLANE.md, section "The admin panel".
            python (Join-Path $PSScriptRoot "live-build\security\admin-panel\panel.py") @RestArgs
        }
        "admin-center" {
            # The Admin Center: the super admin website (licenses, users, devices, guardrails at four
            # levels, user accounts and password recovery, security alerts and SIEM connectors).
            #   admin-center trial   runs it on this PC with stand-in data and a throwaway key
            #   admin-center         runs it with the keys in C:\SpectranoxOS-Build\keys; its own
            #                        database (administrators, users, audit log) is kept on drive D:
            # It stays open until this window is closed or Ctrl+C is pressed.
            # Manual: live-build\security\admin-center\README.md
            $center = Join-Path $PSScriptRoot "live-build\security\admin-center"
            if ($RestArgs.Count -gt 0 -and $RestArgs[0] -eq "trial") {
                $more = @($RestArgs | Select-Object -Skip 1)
                python (Join-Path $center "tests\trial.py") @more
            } else {
                python (Join-Path $center "server.py") --data "D:\SpectranoxOS-Admin" --keydir "C:\SpectranoxOS-Build\keys" @RestArgs
            }
        }
        "start-os" {
            $vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
            if (-not (Test-Path $vbox)) {
                Write-Error "VirtualBox not found at $vbox"
                exit 1
            }
            Ensure-StorageDirs
            $kDir = Join-Path (Get-ConfigValue "OLLAMA_MODELS_DIR" "C:/SpectranoxOS-Models").Replace("/", "\") "knowledge"
            & $vbox setextradata global "GUI/SuppressMessages" "confirmGoingFullscreen,confirmGoingSeamless,confirmGoingScale,remindAboutAutoCapture,remindAboutMouseIntegration" 2>$null
            & $vbox setextradata "Spectranox OS 1.0" "GUI/Fullscreen" "true" 2>$null
            & $vbox setextradata "Spectranox OS 1.0" "GUI/AutoresizeGuest" "on" 2>$null
            # Guard AMD Radeon 780M hosts against VirtualBox VMSVGA D3D11 (amdxx64.dll) 3D crash & ensure audio out
            $vmState = (& $vbox showvminfo "Spectranox OS 1.0" --machinereadable | Select-String '^VMState=').ToString()
            if ($vmState -match 'poweroff') {
                & $vbox modifyvm "Spectranox OS 1.0" --accelerate3d off --audio-out on 2>$null
            }
            # Ensure permanent shared folder for Windows <-> Spectranox OS knowledge/PDF RAG sync
            $sfInfo = (& $vbox showvminfo "Spectranox OS 1.0" --machinereadable | Select-String 'SharedFolderNameMachineMapping.*="spectranox-knowledge"')
            if (-not $sfInfo) {
                & $vbox sharedfolder add "Spectranox OS 1.0" --name "spectranox-knowledge" --hostpath $kDir --automount --auto-mount-point "/mnt/spectranox-knowledge" 2>$null
            }
            & $vbox startvm "Spectranox OS 1.0" --type gui
        }
        "stop-os" {
            $vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
            if (Test-Path $vbox) {
                & $vbox controlvm "Spectranox OS 1.0" acpipowerbutton
            }
        }
        "logs" {
            Ensure-DockerRunning
            docker compose --env-file $EnvFile -f $ComposeFile logs -f --tail 100
        }
        default {
            Write-Host @"
Spectranox Custom Kali OS & DeepSeek-R1 Manager
Usage: .\manage.ps1 <command> [args]

Commands:
  up                           Build & start Ollama (GPU) + Kali Rolling OS Builder
  down                         Stop the Docker stack
  status                       Show containers, Ollama GPU status & DeepSeek tiers
  shell                        Open an interactive shell as spectranox inside Kali Linux Docker
  shell-root                   Open a root shell inside Kali Linux Docker
  pull-models <1.5b|7b|8b|all> Download official DeepSeek-R1 tier(s) + RTX 3050 profiles
  ai <args...>                 Run deepseek-ctl (e.g. 'ai use 7b', 'ai chat', 'ai ask ...')
  rag <cmd> [args...]          Local PDF/docs/workflow RAG (init|index|list|search|ask|chat|export-jsonl)
  browser-ai <cmd> [args...]   Train & run Browser AI (init-model|open <url>|gather|watch|chat)
  spectranox [scan <site>|...] Launch unified Spectranox Security AI & automated recon terminal
  customize [status|list|...]  Manage A-to-Z AI customization, reasoning, wipe-topic, reset & snapshots
  studio [--port 17425]        Start the Web Customization & GPU Retraining Studio; open it with the one-time link it prints
  generate-dataset             Build curated Spectranox Security AI QLoRA JSONL training dataset
  train-ai [args...]           Run real RTX 3050 6GB GPU QLoRA weight fine-tuning -> GGUF -> Ollama `spectranox-security-ai`
  build-model [args...]        Compile & verify `spectranox-security-ai` in Ollama (imports trained GGUF if present)
  patch-iso                    Fast-patch spectranox CLI, deepseek-ctl, RAG & terminal theme into existing ISO
  patch-home-ui                Fast-patch the home screen (top bar, clock widget, dock) into the existing ISO
  patch-packages               Install the packages of live-build/package-lists into the existing ISO and rebuild its initramfs
  bake-os                      One-command deploy: start Ollama + load trained GGUF + verify + bake sudo spectranox into ISO
  install-parrot-tools [core|everything]  Install & configure verified Parrot OS parity tools in Kali
  verify                       Verify live-build toolchain, hooks, wallpaper & AI API
  verify-parrot                Smoke-test installed Parrot OS tools & spectranox credentials
  build-iso                    Build bootable standalone XFCE OS .iso on C:\SpectranoxOS-Build\output
  guard <sub>                  Licenses, image signing, tamper checks, remote updates (run 'guard' for the list)
  panel                        Admin panel in the browser (this PC only): licenses, credits, scan targets, notices, models, updates, switches
  admin-center [trial]         Super admin website: licenses, users, devices, guardrails, accounts, security alerts ('trial' = stand-in data)
  control <sub>                Vendor console: editions, credits, notices, target policies, model catalog, releases (run 'control --help')
  start-os                     Boot the Spectranox OS 1.0 VirtualBox VM GUI
  stop-os                      Send ACPI shutdown to the Spectranox OS 1.0 VirtualBox VM
  logs                         Tail container logs
"@
        }
    }
} finally {
    Pop-Location
}
