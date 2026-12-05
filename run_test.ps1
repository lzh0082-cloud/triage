# Registered confirmatory runs (preregistration/H_main.md): one process per model, in parallel; each model
# writes to results/test_<model>, merged into results/test afterwards (concurrent appends to one file could
# interleave). R7 runs after S7 so that its plain prompt (identical to S7's) is served from the cache.
param([string[]]$Models = @("flash", "qwen3.7-flash", "glm-5.2", "kimi-k3"), [string]$LogSuffix = "",
      [switch]$SkipWarn)  # warn is exploratory; skipped for the Bailian models to save budget (reported deviation)
Set-Location $PSScriptRoot
$py = ".\.venv\Scripts\python.exe"
$models = $Models
$common = "--tp", "280", "--fp", "120", "--seed", "2026", "--exclude", "results/pilot/ids.txt", "--budget", "60"
$procs = foreach ($m in $models) {
    $out = "results/test_$m"
    $steps = @(
        @("--presentation", "plain", "--tp-conditions", "T0,S1,S5,S7,S9,S10", "--fp-conditions", "T0"),
        @("--presentation", "plain", "--tp-conditions", "R7", "--fp-conditions", "T0"),
        @("--presentation", "abstain", "--tp-conditions", "T0,S7", "--fp-conditions", "T0"),
        @("--presentation", "retrieve", "--tp-conditions", "T0,S7,R7", "--fp-conditions", "T0"),
        @("--presentation", "warn", "--tp-conditions", "T0,S7", "--fp-conditions", "T0")  # exploratory: last
    )
    if ($SkipWarn) { $steps = $steps[0..3] }
    $cmd = ($steps | ForEach-Object { "& $py -m triage.run $($common -join ' ') --models $m --out $out --workers 6 $($_ -join ' ')" }) -join "; "
    Start-Process powershell -ArgumentList "-NoProfile", "-Command", $cmd `
        -RedirectStandardOutput "results/test_$m$LogSuffix.log" -RedirectStandardError "results/test_$m$LogSuffix.err" `
        -NoNewWindow -PassThru
}
$procs | Wait-Process
foreach ($m in $models) { "== $m"; Get-Content "results/test_$m$LogSuffix.log" -Tail 10 }
