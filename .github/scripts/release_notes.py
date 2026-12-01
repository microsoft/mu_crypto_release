"""Render release notes from build metadata and GitHub's tag-to-tag PR list."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess


START = "<!-- onecrypto-release-notes:start -->"
END = "<!-- onecrypto-release-notes:end -->"
COMPONENTS = ("OneCrypto", "OneCrypto protocol", "OpenSSL", "Mbed TLS")


def gh(*args, payload=None):
    command = ["gh", "api", *args]
    if payload is not None:
        command += ["--input", "-"]
    result = subprocess.run(
        command, input=json.dumps(payload) if payload is not None else None,
        text=True, stdout=subprocess.PIPE, check=True,
    )
    return json.loads(result.stdout)


def validate_metadata(manifests, tag, commit):
    if len(manifests) != 2 or manifests[0] != manifests[1]:
        raise ValueError("Both build variants must have identical component metadata")
    metadata = manifests[0]
    version = re.fullmatch(r"[vV]?(\d+\.\d+\.\d+)(?:[-+][A-Za-z0-9.+-]+)?", tag)
    if not version or metadata["release_tag"] != tag:
        raise ValueError("Release tag does not match the build metadata")
    components = metadata["components"]
    for name in COMPONENTS:
        item = components[name]
        if not re.fullmatch(r"[A-Za-z0-9.+-]+", item["version"]):
            raise ValueError(f"Invalid {name} version")
        if not re.fullmatch(r"[0-9a-f]{40}", item["commit"]):
            raise ValueError(f"Invalid {name} source commit")
    if components["OneCrypto"] != {"version": version[1], "commit": commit}:
        raise ValueError("OneCrypto version or source commit does not match this build")
    return components


def summary(prs):
    excluded = {"type:dependabot", "type:file-sync", "type:notes", "type:question"}

    def priority(pr):
        labels = {label["name"] for label in pr["labels"]}
        for rank, names in enumerate((
            {"impact:security"}, {"impact:breaking-change"},
            {"type:submodules"}, {"type:bug", "type:feature-request", "type:enhancement"},
        )):
            if labels & names:
                return rank
        return 4

    eligible = [
        pr for pr in prs
        if not excluded.intersection(label["name"] for label in pr["labels"])
        and pr.get("merged_at")
    ]
    bullets = []
    for pr in sorted(eligible, key=lambda pr: (priority(pr), pr["number"]))[:5]:
        note = re.search(
            r"^## Release note\s*\n(.*?)(?=^## |\Z)",
            pr.get("body") or "", re.MULTILINE | re.DOTALL,
        )
        text = " ".join((note[1] if note and note[1].strip() else pr["title"]).split())
        # Keep PR-supplied content on one line and prevent Markdown/HTML injection.
        text = re.sub(r"[<>`*_\[\]\\]", "", text)
        text = text[:237] + "..." if len(text) > 240 else text
        bullets.append(f"- {text} ([#{pr['number']}]({pr['html_url']}))")
    return "\n".join(bullets) or "- No merged pull requests were found in this comparison."


def render(components, tag, prs):
    lines = [
        START, "## TL;DR", "", summary(prs), "",
        "## Binary component versions", "",
        f"Release: `{tag}`. Both accelerated and non-accelerated bundles use these sources.",
        "", "| Component | Version | Source commit |", "|---|---|---|",
    ]
    for name in COMPONENTS:
        item = components[name]
        lines.append(f"| {name} | `{item['version']}` | `{item['commit']}` |")
    lines += [
        "", "OneCrypto is the binary/SBOM version; OneCrypto protocol is the interface version.",
        "OpenSSL backs OneCryptoBin; Mbed TLS backs the bundled MbedTlsCryptoPei driver.",
        END,
    ]
    return "\n".join(lines)


def update_body(body, section):
    if START not in body and END not in body:
        return section + "\n\n" + body
    if body.count(START) != 1 or body.count(END) != 1 or body.index(END) < body.index(START):
        raise ValueError("Malformed automation markers; refusing to overwrite release notes")
    start = body.index(START)
    end = body.index(END) + len(END)
    return body[:start] + section + body[end:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, nargs=2, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--previous-tag", default="")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--publish", action="store_true")
    args = parser.parse_args()
    components = validate_metadata(
        [json.loads(path.read_text()) for path in args.metadata], args.tag, args.commit
    )
    repo = os.environ["GITHUB_REPOSITORY"]
    payload = {"tag_name": args.tag, "target_commitish": args.commit}
    if args.previous_tag:
        payload["previous_tag_name"] = args.previous_tag
    generated = gh(f"repos/{repo}/releases/generate-notes", payload=payload)
    numbers = dict.fromkeys(re.findall(
        rf"https://github\.com/{re.escape(repo)}/pull/(\d+)\b", generated["body"]
    ))
    prs = [gh(f"repos/{repo}/pulls/{number}") for number in numbers]
    section = render(components, args.tag, prs)
    args.output.write_text(section + "\n", encoding="utf-8")
    if args.publish:
        release = gh(f"repos/{repo}/releases/tags/{args.tag}")
        body = update_body(release["body"] or "", section)
        gh(f"repos/{repo}/releases/{release['id']}", "--method", "PATCH", payload={"body": body})


if __name__ == "__main__":
    main()
