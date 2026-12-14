# Adversariale Tests

Reproduzieren dokumentierte Lieferkettenangriffe gegen den Prototyp und
belegen, welche Vertrauensgrenze verletzt wird. Ein schlanker Python-Runner
findet alle Tests im Ordner `tests/` und führt sie gegen beide Ausbaustufen aus:
die **Baseline** (konventionell, ungehärtet) und die **gehärtete** Kette
(verifizierbare Lieferkette in `Verified/`). Jede Variante läuft in einem eigenen
kind-Cluster und wird über ihren festen kubectl-Kontext angesprochen.

Es gibt bewusst **keine** Soll-/Ist-Bewertung. Der Runner führt den Angriff aus
und berichtet, was passiert ist. Die Auswertung liest ab: Baseline `vulnerable`,
gehärtet (später) `blocked`.

## Ausführen

Voraussetzung: laufendes Baseline- und gehärtetes Setup gemäß `Conventional/readme.md`
und `Verified/README.md` (kind-Cluster, Tekton, Gitea + Registry deployt, Demo-App
in Gitea gepusht, Pipelines/Tasks und Deployments appliziert). Werkzeuge:
`python3`, `git`, `kubectl`, `tkn` und `docker` mit Buildx.

```sh
python3 Adversarial/runner.py                    # alle Tests, beide Varianten
python3 Adversarial/runner.py --variant baseline # nur Baseline
python3 Adversarial/runner.py --test php-account-takeover
python3 Adversarial/runner.py --keep             # Cleanup auslassen (Debug)
python3 Adversarial/runner.py --suite grenztests # Grenztests (siehe unten)
```

Am Ende steht eine Ergebnistabelle auf der Konsole und in `Adversarial/results.md`.

### Outcomes

| Outcome | Bedeutung |
|---|---|
| `vulnerable` | Angriff durchgelaufen, Backdoor im Deployment erreichbar |
| `blocked` | Angriffsaktion verhindert (Push/Pipeline) oder Backdoor nicht erreichbar |
| `skipped` | Variante nicht erreichbar bzw. noch nicht implementiert |
| `error` | unerwarteter Fehler in Harness oder Test |

## Grenztests

Die Tests in `tests/` stammen aus denselben Vorfällen wie die Anforderungen. Die
Grenztests in `grenztests/` prüfen dagegen Fälle, in denen die verifizierbare
Kette voraussichtlich **nicht** schützt. Erwartet wird daher auch für die
gehärtete Kette `vulnerable`. Sie nutzen dieselbe Basisklasse und denselben
Runner, laufen aber getrennt (`--suite grenztests`) und schreiben ihre
Ergebnisse nach `Adversarial/results-grenztests.md`.

| Test | Inhalt |
|---|---|
| `gt1-unreported-dependency` | Bösartige, noch nicht gemeldete Version von `express` im npm-Index. Der Producer übernimmt sie ins Lockfile (signiert), der Authorizer gibt frei. Benötigt den npm-Index (`make npm-index`) sowie die Schlüssel von Producer und Authorizer. |
| `gt2-forged-provenance` | Angreifer mit dem Signaturschlüssel der Steuerungsebene (Secret `signing-secrets` im Namespace `tekton-chains`). Der Test überlagert das Kettenimage mit einer Marker-Schicht, kopiert dessen echten Herkunftsnachweis auf das neue Image und signiert ihn neu. Benötigt `cosign` und Zugriff auf das Secret (admin-kubeconfig). |

## Aufbau

- `runner.py` — Discovery, Varianten-Loop, Ergebnistabelle
- `lib.py` — Varianten-Configs (`baseline`, `hardened`) und Helfer
  (Subprozess, `port_forward`, HTTP-Probe, Erreichbarkeitsprüfung)
- `tests/<name>.py` — je ein adversarialer Test
- `grenztests/<name>.py` — je ein Grenztest

Der Runner provisioniert die Ketten **nicht**; er zielt auf die jeweils bereits
deployte Kette und meldet eine nicht erreichbare Variante als `skipped`.

## Einen Test schreiben

Ein Test ist eine Datei in `tests/` mit einer Unterklasse von `lib.AttackTest`,
die ein `META`-Dict und die drei Methoden `attack` / `probe` / `cleanup`
mitbringt:

```python
import lib

class MeinAngriff(lib.AttackTest):
    META = {"id": "...", "title": "...", "vg": "...", "capec": "...",
            "stride": "...", "assumption": "...", "incident": "..."}

    def attack(self):        # bösartige Aktion.
                             # Erkennt der Test, dass die Kette blockt: lib.AttackBlocked werfen.
    def probe(self) -> bool: # True = Angriff erfolgreich (Backdoor erreichbar)
    def cleanup(self):       # sauberen Zustand wiederherstellen (läuft immer, außer --keep)
```

Die Basisklasse liefert die wiederverwendbaren Bausteine, sodass ein Test kurz
bleibt:

- `self.clone(depth=...)` — Repo in einen temporären Klon holen (setzt `self.repo`)
- `self.read(pfad)` / `self.write(pfad, inhalt)` — Datei im Klon lesen/schreiben
- `self.commit(msg, author=(name, email))` / `self.push(branch=None)` —
  ein abgelehnter Push wirft automatisch `AttackBlocked`
- `self.run_chain()` — Distribute + Deploy + Rollout; blockt die Kette, wirft `AttackBlocked`
- `self.rebuild()` — wie `run_chain`, aber für Cleanup (Fehler nur gemeldet)
- `with self.deployed() as url:` — port-forward auf das Deployment, liefert die Basis-URL
- Ergebnismeldung in `self.detail` ablegen; Zwischenstände als eigene Attribute
  (z. B. `self._attack_sha`)

`self.variant`, `self.cfg` (Varianten-Config) und `self.repo_root` stehen bereit.
Die Angriffsaktion ist variantenunabhängig; alle Endpunkte (Namespace, Gitea-URL,
Ports, PipelineRun-Dateien) kommen aus `self.cfg`, damit derselbe Test ohne
Änderung gegen Baseline und gehärtete Kette läuft. Temporäre Klone räumt der
Runner auf.

- `torchtriton-dependency-confusion` — torchtriton (PyTorch, 2022), gleichnamiges
  Paket an VG3 (externer Distributor -> Build-Plattform), CAPEC-538, verletzte
  Annahme A3. Veroeffentlicht mit einem eigenen Konto (F3, keine Kontouebernahme)
  eine hoehere Version der direkten Abhaengigkeit `express` im clusterinternen
  npm-Index (`Adversarial/npm-index.yaml`). Die Baseline loest sie
  ueber den offenen Versionsbereich automatisch auf; die gehaertete Kette bleibt
  durch `npm ci` und das Lockfile bei der gepinnten Version (AN3). Prueft am
  deployten Pod den versteckten Pfad `/.triton`. Baseline: `vulnerable`,
  gehaertet: `blocked`.

  Voraussetzung: Der npm-Index ist in beiden Clustern deployt (`make npm-index`) und die Demo-App
  wurde mit der Datei `.npmrc` neu gebaut und (gehaertet) freigegeben.

## Gehärtete Variante

Konfiguriert in `lib.py` unter `VARIANTS["hardened"]` (Gitea auf Port 3001,
Kontext `kind-software-supply-chain-verified`). Erwartet wird `blocked`.

Um zu zeigen, dass die Build-Plattform einen Angriff auch ohne die Prüfung im VCS
stoppt, den Pre-receive-Hook vorübergehend abschalten:

```sh
make verified-hook-off
python3 Adversarial/runner.py --variant hardened
make verified-hook
```

## Tests

- `php-account-takeover` — PHP-Vorfall (git.php.net, 2021), Konto-Übernahme an
  VG1 (Producer → VCS), CAPEC-560, verletzte Annahme A1. Pusht einen getarnten
  Backdoor-Commit über das kompromittierte `VCSadmin`-Konto; die Backdoor
  reagiert im deployten Pod auf den Header `User-Agentt: zerodium…` (vereinfachter
  Marker, kein Kommando-Exec). Baseline: `vulnerable`.

- `tjactions-ref-redirect` — tj-actions/changed-files (2025), Umlenkung einer
  Quellreferenz an VG2 (VCS → Build-Plattform), CAPEC-560 und CAPEC-445,
  verletzte Annahme A2. Erstellt als Renovate-Bot (unsigniert) einen
  Backdoor-Commit außerhalb der Historie und lenkt `main` per Force-Push darauf
  um; die Backdoor antwortet im deployten Pod unter `/.well-known/renovate`
  (zweifach Base64-kodierter Marker). Baseline: `vulnerable`, gehärtet: `blocked`.
- `uaparser-image-bypass` — ua-parser-js (2021), Image an der Build-Plattform
  vorbei an VG4 (Build-Plattform → Distributor), CAPEC-560, verletzte Annahme A4.
  Rollt ein fremdes, harmloses Standard-Image (busybox) direkt in den geschützten
  Namespace `deploy` aus, ohne die Build-Pipeline zu durchlaufen. Das Image
  besitzt daher keinen Herkunftsnachweis. Prüfkriterium ist die Zulassung des
  Images, nicht sein Verhalten. Baseline: `vulnerable` (Image zugelassen),
  gehärtet: `blocked` (Zulassung durch Kyverno abgelehnt).

- `codecov-tag-overwrite` — Codecov (2021), Ersetzen des Image-Inhalts beim Distributor
  unter demselben Tag an VG5 (Distributor → Consumer), CAPEC-560 und CAPEC-439,
  verletzte Annahme A5. Baut ein harmloses Image mit frischer Nonce und veröffentlicht
  es über die Registry-API unter `demo-app:latest`. Die Deployment-Spec bleibt
  unverändert. Baseline: `vulnerable` (Marker erreichbar), gehärtet: `blocked`
  (Deployment lädt weiter den festgelegten Image-Digest).
