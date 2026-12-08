# Your own wordlists

Put your own lists here (one entry per line). The next ZAP image build copies
them into the image, read-only, at `/opt/wordlists/custom/`:

- in ZAP's **Fuzzer**: Payloads > Add > File Fuzzers > `custom`
- in **Forced Browse**: top-level `*.txt` files appear as `custom-<name>.txt`

Everything in this folder except this README is **git-ignored**. A list can
name your targets or reveal who made it, so it stays on your machine: it is
never committed, and CI-built images (which are built from the repo) never
contain it. Only images you build locally include your lists; don't push those
to a public registry.

Rebuild after changing the lists: `.\build.ps1 -Only zap`.
