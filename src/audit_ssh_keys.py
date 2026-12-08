#!/usr/bin/env python3
import argparse
import datetime
import os
import re
import subprocess
import sys
from pathlib import Path


def parse_ssh_keygen_line(line: str) -> tuple[str, str, str, str]:
    """
    Extrai (tamanho, fingerprint, comentario, algoritmo) da saída de:
    ssh-keygen -lf <ficheiro.pub>
    Exemplo:
    4096 SHA256:MuhWnRw3... leopoldo.silva@ccg.pt (RSA)
    """
    parts = line.strip().split(None, 2)
    if len(parts) < 2:
        raise ValueError(f"Linha inesperada do ssh-keygen: {line!r}")

    tamanho = parts[0]
    fingerprint = parts[1]
    resto = parts[2] if len(parts) == 3 else ""

    match = re.search(r"\(([^()]+)\)\s*$", resto)
    if match:
        algoritmo = match.group(1).strip()
        comentario = resto[: match.start()].strip()
    else:
        algoritmo = ""
        comentario = resto.strip()

    return tamanho, fingerprint, comentario, algoritmo


def get_file_date(path: Path) -> str:
    """Devolve a data de modificação do ficheiro em AAAA-MM-DD."""
    ts = path.stat().st_mtime
    dt = datetime.datetime.fromtimestamp(ts)
    return dt.strftime("%Y-%m-%d")


def inspect_pub_key(pub_path: Path, origem: str) -> str | None:
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-lf", str(pub_path)],
            capture_output=True,
            text=True,
            check=True,
        )
    except FileNotFoundError:
        print(
            "Erro: 'ssh-keygen' não foi encontrado no PATH. "
            "Instale o OpenSSH Client (no Windows: Definições -> Funcionalidades opcionais -> OpenSSH Client).",
            file=sys.stderr,
        )
        sys.exit(1)
    except subprocess.CalledProcessError as exc:
        print(f"Aviso: não foi possível ler '{pub_path}': {exc.stderr.strip()}", file=sys.stderr)
        return None

    first_line = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
    if not first_line:
        return None

    tamanho, fingerprint, comentario, algoritmo = parse_ssh_keygen_line(first_line)

    filename = pub_path.stem

    priv_path = pub_path.with_suffix("")
    target_for_date = priv_path if priv_path.is_file() else pub_path
    data = get_file_date(target_for_date)

    return "\t".join([
        filename,
        algoritmo,
        tamanho,
        fingerprint,
        comentario,
        origem,
        data,
        "",  # Objetivo (para preencher manualmente)
    ])


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Gera linhas TSV do catálogo de chaves SSH a partir de ficheiros .pub."
    )
    parser.add_argument(
        "-p",
        "--pasta",
        default=str(Path.home() / ".ssh"),
        help="Pasta onde procurar ficheiros *.pub (por omissão: ~/.ssh).",
    )
    parser.add_argument(
        "-o",
        "--origem",
        required=True,
        help="Nome da origem/máquina a registar (ex.: orion, pc-pessoal, backup-usb).",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Procura também em subpastas dentro da pasta indicada.",
    )
    parser.add_argument(
        "--header",
        action="store_true",
        help="Imprime a linha de cabeçalho antes dos resultados.",
    )

    args = parser.parse_args()
    root_dir = Path(os.path.expanduser(args.pasta)).resolve()

    if not root_dir.exists() or not root_dir.is_dir():
        print(f"Erro: a pasta '{root_dir}' não existe ou não é um diretório.", file=sys.stderr)
        sys.exit(1)

    if args.header:
        print("FileName\tAlgorítmo\tTamanho\tFingerprint\tComentário\tOrigem\tData\tObjetivo")

    iterator = root_dir.rglob("*.pub") if args.recursive else root_dir.glob("*.pub")
    pub_files = sorted(p for p in iterator if p.is_file())

    for pub_file in pub_files:
        row = inspect_pub_key(pub_file, args.origem)
        if row:
            print(row)


if __name__ == "__main__":
    main()
