# Completes only the conditions the registered hypotheses need (budget): Kimi and Qwen, in parallel.
# Skipped for these two models (reported deviation): S1, S10 (plain), the false alerts under abstain, and R7
# under retrieve. R7 under plain is identical to S7 and comes from the cache at no cost.
Set-Location $PSScriptRoot
$py = ".\.venv\Scripts\python.exe"
$common = "--tp 280 --fp 120 --seed 2026 --exclude results/pilot/ids.txt --budget 60 --workers 6"
$plan = @{
    "kimi-k3"       = @("--presentation plain --tp-conditions T0 --fp-conditions T0",
                        "--presentation retrieve --tp-conditions T0,S7 --fp-conditions T0")
    "qwen3.7-flash" = @("--presentation plain --tp-conditions T0,S5,S7,S9 --fp-conditions T0",
                        "--presentation plain --tp-conditions R7 --fp-conditions NONE",
                        "--presentation abstain --tp-conditions T0,S7 --fp-conditions NONE",
                        "--presentation retrieve --tp-conditions T0,S7 --fp-conditions T0")
}
$procs = foreach ($m in $plan.Keys) {
    $cmd = ($plan[$m] | ForEach-Object { "& $py -m triage.run $common --models $m --out results/test_$m $_" }) -join "; "
    Start-Process powershell -ArgumentList "-NoProfile", "-Command", $cmd -RedirectStandardOutput "results/test_${m}_core.log" `
        -RedirectStandardError "results/test_${m}_core.err" -NoNewWindow -PassThru
}
$procs | Wait-Process
foreach ($m in $plan.Keys) { "== $m"; Get-Content "results/test_${m}_core.log" | Select-String "recorded|STOPPED" }
