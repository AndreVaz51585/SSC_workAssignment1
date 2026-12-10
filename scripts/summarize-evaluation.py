#!/usr/bin/env python3
"""Summarize actual CSV results; never read runtime credentials or token/keystore files."""
import csv
import statistics
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "docs/evaluation"
checks = list(csv.DictReader((root / "container-checks.csv").open()))
metrics = list(csv.DictReader((root / "container-metrics.csv").open()))
log = (root / "container-run.log").read_text()
end_match = re.search(r"\[ATTACK\] DROP_END accepted=false forwardedBytes=(\d+)", log)
sintel = next(row for row in metrics if row["movie"] == "sintel.mp4")
forwarded = int(end_match.group(1)) if end_match else None
original_bytes = int(sintel["originalBytes"])
def test_count(task):
    return sum(int(ET.parse(path).getroot().get("tests",0)) for path in (root.parents[1] / "build/test-results" / task).glob("TEST-*.xml"))
native_count = test_count("test")
container_count = test_count("evaluateContainers")
passed = sum(row["result"] == "PASS" for row in checks)
lines = ["# Resultados experimentais", "", f"Gerado dos CSV em {datetime.now().astimezone().isoformat(timespec='seconds')}. Não editar os valores manualmente.", "",
         f"{passed}/{len(checks)} verificações passaram em servidores Docker. {len(metrics)} downloads completos, SHA256 comparado com o original em cada repetição.", "",
         "| Suite | Filme | Bytes | Blocos | Mediana media ms | Mediana MB/s | Intervalo MB/s |",
         "|---|---|---:|---:|---:|---:|---:|"]
for suite in dict.fromkeys(row["suite"] for row in metrics):
    for movie in dict.fromkeys(row["movie"] for row in metrics):
        rows = [row for row in metrics if row["suite"] == suite and row["movie"] == movie]
        if not rows:
            continue
        speeds = [float(row["throughputKBps"]) / 1000 for row in rows]
        times = [float(row["mediaMs"]) for row in rows]
        lines.append(f"| {suite} | {movie} | {rows[0]['originalBytes']} | {rows[0]['forwardedBlocks']} | {statistics.median(times):.3f} | {statistics.median(speeds):.3f} | {min(speeds):.3f}–{max(speeds):.3f} |")
lines += ["", "Três amostras por combinação depois de um range de aquecimento excluído. Ficheiros em cache, portas Docker locais. Throughput da camada de registos inclui receção/verificação/encaminhamento e exclui handshake; requestMs inclui pedido HTTP e handshake. Não atribuir diferenças pequenas exclusivamente ao algoritmo nem generalizar para outras máquinas/redes.", "",
          "## Ataques e limites", "", f"Intermediário TCP contra origem Docker AES256GCM: assinatura ClientHello alterada, bit no ciphertext/tag, bloco repetido, reordenação, omissão de bloco, registo truncado, END omitido e header alterado. Oito rejeições, nenhuma transferência completa. END omitido encaminhou {forwarded} de {original_bytes} bytes e reteve {original_bytes-forwarded if forwarded is not None else '?'} bytes finais: incompletude detetada, não ausência total de plaintext.", "",
          f"Regressão normal: {native_count} testes; avaliação Docker separada: {container_count} métodos/{len(checks)} verificações. Certificados/M2/CSRF/downgrade/framing têm também testes nativos anteriores; não alegar que todos foram novamente injetados em Docker. FS depende de ECDHE/assunções/descarte; ECIES estático continua sem FS próprio. Não há prova formal, teste de todo DoS nem garantia de apagar cópias internas JVM.", "",
          "Driver/proxy HTTP no host; AS e origens em Docker Linux. Ambiente/imagem em environment.txt e image-id.txt; CSV por cenário/download e logs preservam evidência. Privadas/passwords/tokens ficam apenas no runtime ignorado, não nestes ficheiros.", ""]
(root / "results-summary.md").write_text("\n".join(lines))
selected = []
for line in (root / "container-run.log").read_text().splitlines():
    if any(label in line for label in ["[PASS] AUTH-01:", "[PASS] AUTH-02:", "[PASS] AUTH-04:", "[PASS] JWT-01:", "[ATTACK]", "[PASS] PERSIST-"]):
        selected.append(line.strip())
(root / "report-excerpts.txt").write_text("\n".join(selected) + "\n")
print(f"Evidence summary: {passed}/{len(checks)} PASS; {len(metrics)} full downloads")
