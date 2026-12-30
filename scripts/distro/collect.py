"""collect.py CONSOLE_LOG OUT_DIR LABEL: puts the result files a test machine sent over its serial console back
together, prints what matters, and fails when a test failed or the machine never finished."""
import base64, gzip, os, re, sys

console, out, label = sys.argv[1], sys.argv[2], sys.argv[3]
log = open(console, errors="replace").read()
os.makedirs(out, exist_ok=True)
chunks = {}
for name, n, data in re.findall(r"ESSD (\w+) (\d+) ([A-Za-z0-9+/=]+)", log):
    chunks.setdefault(name, {})[int(n)] = data
files, problems = {}, []
for name, total in ((n, int(t)) for n, t in re.findall(r"ESSE (\w+) (\d+)", log)):
    c = chunks.get(name, {})
    try:
        files[name] = gzip.decompress(base64.b64decode("".join(c[i] for i in range(1, total + 1)))).decode("utf-8", "replace")
    except Exception as e:  # a line lost or mixed up on the console
        problems.append(f"{name} arrived damaged ({type(e).__name__})")
        continue
    open(f"{out}/{name}.txt", "w").write(files[name])
problems += sorted(set(re.findall(r"ESSFAIL [^\r\n]*", log)))
if "ESSDONE" not in log:
    problems.append("the machine did not finish")
    print("\n".join(log.splitlines()[-60:]))
variant = files.get("variant")
if variant is not None:  # a run under a condition (variant.sh): its lines say all of it
    print(variant)
    for name in ("report", "planted", "truth"):
        if name in files:
            print(f"::group::{name}\n{files[name]}\n::endgroup::")
    problems += [line[2:] for line in variant.splitlines() if line.startswith("V FAIL")]
    if "V DONE" not in variant:
        problems.append("the variant script did not finish")
    skipped = [line for line in variant.splitlines() if line.startswith("V SKIP condition")]
    verdict = "; ".join(problems) if problems else (skipped[0][2:] if skipped else "ok")
    diffs = sum(line.startswith("V DIFF") for line in variant.splitlines())
    print(f"RESULT {label}: {verdict} (diff lines: {diffs})")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(f"**{label}**: {verdict} (diff lines: {diffs})\n")
    if problems:
        print(f"::error title={label}::{len(problems)} problem(s)")
    sys.exit(1 if problems else 0)
rerun = files.get("rerun", "")
if "ESSDONE" in log and not rerun:
    problems.append("no test results")
for line in rerun.splitlines():
    m = re.match(r"== (\w+) rc=(\d+)(.*)", line)
    if m and m.group(2) != "0":
        problems.append(f"{m.group(1)} rc={m.group(2)}{m.group(3)}")
    if re.match(r"== report2? \w+ rc=[1-9]", line):
        problems.append(line.strip("= "))
ufw = files.get("ufwreal", "")
if ufw.startswith("ufw:"):
    check = re.search(r"^UFWCHECK (.*)$", ufw, re.M)
    if not check or not check.group(1).startswith("ok"):
        problems.append("real ufw: " + (check.group(1).strip() if check else "the check did not run"))
check = re.search(r"^RELOADCHECK (.*)$", files.get("reload", ""), re.M)
if "ESSDONE" in log and (not check or not check.group(1).startswith("ok")):
    problems.append("system sshd reload: " + (check.group(1).strip() if check else "the check did not run"))
check = re.search(r"^RISKYCHECK (.*)$", files.get("risky", ""), re.M)
if "ESSDONE" in log and (not check or check.group(1) != "ok"):
    problems.append("services to switch off: " + (check.group(1).strip() if check else "the check did not run"))
for name in ("product", "rerun", "reload", "ufwreal", "risky"):
    print(f"::group::{name}\n{files.get(name, '(none)')}\n::endgroup::")
verdict = "; ".join(problems) if problems else "ok"
print(f"RESULT {label}: {verdict}")
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(f"**{label}**: {verdict}\n")
if problems:
    print(f"::error title={label}::{verdict}")
    sys.exit(1)
