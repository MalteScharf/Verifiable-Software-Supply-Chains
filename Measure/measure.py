"""Laufzeitmessung der Lieferkette als Messreihe über beide Ausbaustufen.

Gemessen wird mit time.perf_counter(). Die Uhr ist monoton und hat die
höchste verfügbare Auflösung. Verwendet werden nur Differenzen zweier Aufrufe.

Messgrößen (in Sekunden):
  build      Distribute-PipelineRun angelegt bis abgeschlossen. Enthält in der
             verifizierbaren Kette die Prüftasks (AN1 bis AN3) und die
             Stückliste (AN5).
  nachweis   Build abgeschlossen bis Tekton Chains den Herkunftsnachweis
             signiert hat (AN4). Nur in der verifizierbaren Kette.
  deploy     Deploy-PipelineRun angelegt bis der neue Pod läuft. Enthält in der
             verifizierbaren Kette die Zulassungskontrolle (AN6, AN7).
  zulassung  Antwortzeit des API-Servers auf das Anlegen eines Pods mit dem
             laufenden Image (Probelauf mit --dry-run=server). In der
             verifizierbaren Kette mit Kyverno und Prüfdienst.
  gesamt     build + nachweis + deploy

Zusätzlich wird gemessen, wie viel Speicher die Artefakte in der Registry
belegen (in Bytes). Die Werte stammen aus den Manifesten der Registry. Dort
ist für jede abgelegte Datei (Blob) ihre exakte Größe angegeben.
  groesse_image        Layer und Konfiguration des Images. Die Layer liegen
                       in der Registry komprimiert vor.
  groesse_stueckliste  die Stückliste als JSON-Datei, Tag sha256-<digest>.sbom (AN5)
  groesse_nachweis     der signierte Herkunftsnachweis als JSON-Datei,
                       Tag sha256-<digest>.att (AN4)
Stückliste und Nachweis gibt es nur in der verifizierbaren Kette.

Je Lauf wird außerdem die Dauer jedes Tasks im Build erfasst. Start- und
Endzeit stehen im Status der TaskRuns (startTime, completionTime). Tekton gibt
sie in ganzen Sekunden an. Die Task-Zeiten sind daher auf eine Sekunde genau.

Messreihe: Mit --runs N werden N gewertete Läufe je Ausbaustufe gemessen. Davor
laufen --warmup Aufwärmläufe (Standard 1 bei einer Messreihe). Sie füllen die
Caches nach dem Start der Cluster und werden mit aufwaermen=1 markiert, damit
die Auswertung sie auslassen kann. Die Ausbaustufen wechseln sich ab, und ihre
Reihenfolge dreht sich in jeder Runde um (A B, B A, ...). So treffen
Schwankungen des Rechners beide Stufen gleich. Alle Läufe einer Messreihe
tragen dieselbe Kennung in der Spalte serie (Startzeit der Reihe).
Schlägt ein Lauf fehl, wird er übersprungen. Nach drei Fehlern in Folge bricht
die Messreihe ab. Jeder Lauf wird sofort gespeichert, ein Abbruch mit Ctrl+C
verliert daher keine fertigen Läufe.

Genauigkeit: Der Abschluss eines PipelineRuns wird alle POLL Sekunden über
kubectl abgefragt. Die Messwerte sind daher auf etwa eine Sekunde genau.

Voraussetzungen: beide Ketten eingerichtet und erreichbar. In der
verifizierbaren Kette ist der aktuelle Stand von main freigegeben (AN2b).

Aufruf im Hauptordner des Repos:
  python3 Measure/measure.py                     # ein Lauf je Ausbaustufe
  python3 Measure/measure.py --variant hardened  # nur eine
  python3 Measure/measure.py --runs 20           # Messreihe, 1 Aufwärmlauf + 20 Läufe je Stufe
Über make: make measure RUNS=20 (optional WARMUP=..., VARIANT=...).
Ergebnis: eine Zeile je Lauf in Measure/results.csv und eine Zeile je Task in
Measure/results-tasks.csv.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Adversarial"))
import lib  # noqa: E402  (Varianten-Konfiguration und kubectl-Helfer)

RESULTS = ROOT / "Measure" / "results.csv"
FIELDS = ["zeitpunkt", "variante", "build", "nachweis", "deploy", "zulassung", "gesamt",
          "groesse_image", "groesse_stueckliste", "groesse_nachweis",
          "serie", "lauf", "aufwaermen", "pod_neu"]
TASK_RESULTS = ROOT / "Measure" / "results-tasks.csv"
TASK_FIELDS = ["serie", "lauf", "aufwaermen", "variante", "pipelinerun", "task", "dauer"]
MEASURED = FIELDS[2:10]  # Messgrößen, die auf der Konsole ausgegeben werden
MAX_FAILURES = 3         # Fehler in Folge, nach denen die Messreihe abbricht
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json, "
                  "application/vnd.docker.distribution.manifest.v2+json")
POLL = 0.5  # Abfrageintervall in Sekunden


# ---- Helfer ------------------------------------------------------------- #
def get(cfg: dict, *args: str) -> str:
    """kubectl-Abfrage im Kontext der Variante, liefert stdout."""
    return lib.run(lib.kubectl(cfg, *args), check=False).stdout.strip()


def remote_sha(cfg: dict) -> str:
    """Aktueller Commit von main im VCS (Build-Auftrag nach AN2a)."""
    url = (f"http://{cfg['gitea_user']}:{cfg['gitea_password']}"
           f"@{cfg['gitea_host']}/{cfg['repo_path']}")
    out = lib.run(["git", "ls-remote", url, f"refs/heads/{cfg['branch']}"]).stdout
    return out.split()[0]


def start_pipelinerun(cfg: dict, run_file: str, **placeholders: str) -> str:
    """Legt einen PipelineRun an. Platzhalter wie __REVISION__ werden ersetzt."""
    manifest = (ROOT / run_file).read_text()
    for key, value in placeholders.items():
        manifest = manifest.replace(f"__{key}__", value)
    return lib.run(
        lib.kubectl(cfg, "create", "-f", "-", "-o", "jsonpath={.metadata.name}"),
        input=manifest,
    ).stdout.strip()


def wait_until(check, timeout: float, what: str) -> None:
    """Ruft check() alle POLL Sekunden auf, bis es True liefert."""
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if check():
            return
        time.sleep(POLL)
    raise TimeoutError(f"{what}: nach {timeout} s nicht abgeschlossen")


def wait_pipelinerun(cfg: dict, name: str, timeout: float) -> None:
    def done() -> bool:
        status = get(cfg, "get", "pipelinerun", name,
                     "-o", "jsonpath={.status.conditions[0].status}")
        if status == "False":
            raise RuntimeError(f"PipelineRun {name} fehlgeschlagen")
        return status == "True"
    wait_until(done, timeout, f"PipelineRun {name}")


def wait_signed(cfg: dict, name: str, timeout: float = 300) -> None:
    """Wartet, bis Tekton Chains den PipelineRun als signiert markiert (AN4)."""
    def done() -> bool:
        value = get(cfg, "get", "pipelinerun", name,
                    "-o", r"jsonpath={.metadata.annotations.chains\.tekton\.dev/signed}")
        if value == "failed":
            raise RuntimeError(f"Tekton Chains konnte {name} nicht signieren")
        return value == "true"
    wait_until(done, timeout, f"Herkunftsnachweis zu {name}")


def built_digest(cfg: dict, pipelinerun: str) -> str:
    """Digest des gebauten Images aus dem Result IMAGE_DIGEST des Build-Tasks."""
    return get(cfg, "get", "taskrun",
               "-l", f"tekton.dev/pipelineRun={pipelinerun},tekton.dev/pipelineTask=build-and-push",
               "-o", "jsonpath={.items[0].status.results[?(@.name=='IMAGE_DIGEST')].value}")


def generation(cfg: dict) -> str:
    return get(cfg, "get", "deployment", cfg["deployment"], "-n", cfg["deploy_ns"],
               "-o", "jsonpath={.metadata.generation}")


# ---- Messschritte ------------------------------------------------------- #
def deploy(cfg: dict, build_run: str) -> bool:
    """Deploy-Pipeline starten und warten, bis der neue Pod läuft.
    Liefert False, wenn das Deployment unverändert blieb (kein neuer Pod)."""
    before = generation(cfg)
    if cfg.get("image_repo"):  # verifizierbare Kette: Image über den Digest (AN6)
        image = f"{cfg['image_repo']}@{built_digest(cfg, build_run)}"
        name = start_pipelinerun(cfg, cfg["deploy_run"], IMAGE=image)
    else:                      # Baseline: Rollout-Restart auf den Tag
        name = start_pipelinerun(cfg, cfg["deploy_run"])
    wait_pipelinerun(cfg, name, timeout=300)
    lib.run(lib.kubectl(cfg, "rollout", "status", f"deployment/{cfg['deployment']}",
                        "-n", cfg["deploy_ns"], "--timeout=180s"))
    if generation(cfg) == before:
        print("    ! Deployment unverändert (gleicher Digest), kein neuer Pod gestartet")
        return False
    return True


def admission(cfg: dict) -> float:
    """Antwortzeit der Zulassung für einen Pod mit dem laufenden Image."""
    image = get(cfg, "get", "deployment", cfg["deployment"], "-n", cfg["deploy_ns"],
                "-o", "jsonpath={.spec.template.spec.containers[0].image}")
    t0 = time.perf_counter()
    lib.run(lib.kubectl(cfg, "run", "messung-zulassung", "-n", cfg["deploy_ns"],
                        f"--image={image}", "--restart=Never",
                        "--dry-run=server", "-o", "name"))
    return time.perf_counter() - t0


def parse_time(value: str) -> datetime.datetime:
    """Zeitstempel von Kubernetes (RFC 3339, z. B. 2026-11-27T10:00:00Z)."""
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def task_durations(cfg: dict, pipelinerun: str) -> list[tuple[str, float]]:
    """Dauer jedes Tasks eines PipelineRuns aus startTime und completionTime
    der TaskRuns, sortiert nach dem Start."""
    out = get(cfg, "get", "taskrun", "-l", f"tekton.dev/pipelineRun={pipelinerun}",
              "-o", "json")
    tasks = []
    for item in json.loads(out or "{}").get("items", []):
        status = item.get("status", {})
        if not status.get("startTime") or not status.get("completionTime"):
            continue
        name = item["metadata"].get("labels", {}).get("tekton.dev/pipelineTask",
                                                      item["metadata"]["name"])
        start, end = parse_time(status["startTime"]), parse_time(status["completionTime"])
        tasks.append((start, name, (end - start).total_seconds()))
    return [(name, seconds) for _, name, seconds in sorted(tasks)]


def manifest(api, repo: str, ref: str) -> dict | None:
    status, _, body = api.request("GET", f"/v2/{repo}/manifests/{ref}",
                                  headers={"Accept": MANIFEST_TYPES})
    return json.loads(body) if status == 200 else None


def image_size(api, repo: str, digest: str) -> int | str:
    """Speicher des Images in der Registry: Konfiguration plus alle Layer."""
    m = manifest(api, repo, digest)
    return m["config"]["size"] + sum(layer["size"] for layer in m["layers"]) if m else ""


def file_size(api, repo: str, tag: str) -> int | str:
    """Speicher eines angehängten Artefakts (Stückliste oder Nachweis) in der Registry.
    Die Datei liegt als Layer unter dem Tag. Fehlt der Tag, bleibt das Feld leer."""
    m = manifest(api, repo, tag)
    if not m:
        return ""
    if len(m["layers"]) > 1:  # mehrere Builds mit demselben Digest
        print(f"    ! {tag}: {len(m['layers'])} Dateien, gemessen wird die neueste")
    return m["layers"][-1]["size"]


def sizes(cfg: dict, digest: str) -> dict:
    """Speicherbedarf von Image, Stückliste und Herkunftsnachweis in der Registry."""
    repo, tag = cfg["registry_repo"], digest.replace(":", "-")
    with lib.registry_api(cfg) as api:
        return {
            "groesse_image": image_size(api, repo, digest),
            "groesse_stueckliste": file_size(api, repo, f"{tag}.sbom"),
            "groesse_nachweis": file_size(api, repo, f"{tag}.att"),
        }


def measure(variant: str) -> tuple[dict, list[tuple[str, float]]]:
    """Ein Messlauf einer Ausbaustufe. Liefert die Messwerte und die Task-Zeiten."""
    cfg = lib.VARIANTS[variant]

    t0 = time.perf_counter()
    build_run = start_pipelinerun(cfg, cfg["distribute_run"], REVISION=remote_sha(cfg))
    wait_pipelinerun(cfg, build_run, timeout=600)
    t1 = time.perf_counter()
    if variant == "hardened":
        wait_signed(cfg, build_run)
    t2 = time.perf_counter()
    new_pod = deploy(cfg, build_run)
    t3 = time.perf_counter()

    row = {
        "zeitpunkt": datetime.datetime.now().isoformat(timespec="seconds"),
        "variante": variant,
        "build": round(t1 - t0, 1),
        "nachweis": round(t2 - t1, 1) if variant == "hardened" else "",
        "deploy": round(t3 - t2, 1),
        "zulassung": round(admission(cfg), 2),
        "gesamt": round(t3 - t0, 1),
        **sizes(cfg, built_digest(cfg, build_run)),
        "pod_neu": int(new_pod),
    }
    tasks = [(build_run, name, round(seconds, 1))
             for name, seconds in task_durations(cfg, build_run)]
    return row, tasks


def save(path: Path, fields: list[str], rows: list[dict]) -> None:
    """Hängt Zeilen an eine CSV-Datei an. Hat eine ältere Datei weniger
    Spalten, wird die Kopfzeile ergänzt. Alte Zeilen bleiben erhalten."""
    new = not path.exists()
    if not new:
        with path.open(newline="") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames != fields:
                old = list(reader)
                with path.open("w", newline="") as out:
                    writer = csv.DictWriter(out, fieldnames=fields, restval="")
                    writer.writeheader()
                    writer.writerows(old)
    with path.open("a", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, restval="")
        if new:
            writer.writeheader()
        writer.writerows(rows)


def schedule(variants: list[str], rounds: int) -> list[tuple[int, str]]:
    """Reihenfolge der Läufe. Die Stufen wechseln sich ab, und ihre Reihenfolge
    dreht sich in jeder Runde um (A B, B A, A B, ...)."""
    plan = []
    for r in range(rounds):
        order = variants if r % 2 == 0 else list(reversed(variants))
        plan += [(r + 1, v) for v in order]
    return plan



def print_report(row: dict) -> None:
    for key in MEASURED:
        if row[key] == "":
            continue
        if key.startswith("groesse_"):
            print(f"    {key:<20} {row[key] / 1024:>9.1f} KiB")
        else:
            print(f"    {key:<20} {row[key]:>9} s")


def main() -> int:
    parser = argparse.ArgumentParser(description="Laufzeitmessung der Lieferkette")
    parser.add_argument("--variant", choices=list(lib.VARIANTS),
                        help="nur diese Ausbaustufe messen (Standard: beide)")
    parser.add_argument("--runs", type=int, default=1,
                        help="gewertete Läufe je Ausbaustufe (Standard: 1)")
    parser.add_argument("--warmup", type=int, default=None,
                        help="Aufwärmläufe je Ausbaustufe vor der Messreihe "
                             "(Standard: 1 bei --runs > 1, sonst 0)")
    args = parser.parse_args()
    warmup = args.warmup if args.warmup is not None else (1 if args.runs > 1 else 0)
    if args.runs < 1 or warmup < 0:
        parser.error("--runs muss mindestens 1 sein, --warmup mindestens 0")

    variants = [args.variant] if args.variant else list(lib.VARIANTS)
    plan = schedule(variants, warmup + args.runs)

    for variant in variants:
        ok, why = lib.variant_reachable(lib.VARIANTS[variant])
        if not ok:
            print(f"{variant}: nicht erreichbar ({why}). Messreihe nicht gestartet.")
            return 1

    serie = datetime.datetime.now().isoformat(timespec="seconds")
    failures = done = 0
    for i, (lauf, variant) in enumerate(plan, 1):
        warm = int(lauf <= warmup)
        print(f"[{i}/{len(plan)}] Runde {lauf}, {variant}"
              f"{' (Aufwärmen)' if warm else ''}: Messlauf startet")
        try:
            row, tasks = measure(variant)
        except KeyboardInterrupt:
            print("Abgebrochen. Fertige Läufe sind gespeichert.")
            return 130
        except Exception as exc:  # ein fehlgeschlagener Lauf beendet die Reihe nicht
            failures += 1
            print(f"    ! Lauf fehlgeschlagen: {exc}")
            if failures >= MAX_FAILURES:
                print(f"{MAX_FAILURES} Fehler in Folge, Messreihe abgebrochen.")
                return 1
            continue
        failures = 0
        done += 1
        meta = {"serie": serie, "lauf": lauf, "aufwaermen": warm}
        save(RESULTS, FIELDS, [{**row, **meta}])
        save(TASK_RESULTS, TASK_FIELDS,
             [{**meta, "variante": variant, "pipelinerun": run, "task": name, "dauer": sec}
              for run, name, sec in tasks])
        print_report(row)
        for _, name, sec in tasks:
            print(f"      task {name:<22} {sec:>7} s")

    print(f"{done} von {len(plan)} Läufen gespeichert (Serie {serie}) in "
          f"{RESULTS.relative_to(ROOT)} und {TASK_RESULTS.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
