<p align="center">
  <img src="docs/banner.svg" alt="hushhound, iz süren bir köpek: kod ve git geçmişi için sır tarayıcı" width="100%">
</p>

<p align="center"><a href="README.md">English</a> · <b>Türkçe</b></p>

# hushhound

hushhound; dosyalarınızı, git geçmişinizin her commit'ini ve yapmak üzere olduğunuz commit'i API
anahtarları, token'lar, özel anahtarlar ve parolalar için tarar. 254 kural, kuralların
yakalamadıkları için yerleşik bir sınıflandırıcı, tek bir program. Ağa yalnızca `--verify` ile anahtar kontrolü istediğinizde çıkar.

Bu sayfa kurulumu ve temel kullanımı anlatır. Kurallar, yapılandırma ve karşılaştırmalı test
sonuçlarının tamamı [İngilizce README](README.md)'de.

## Hızlı başlangıç

```sh
go install github.com/shizukaprotect/hushhound@latest

hushhound scan            # şu an elinizdeki dosyalar
hushhound history         # silinmiş sırlar dahil her commit
hushhound install-hook    # gelecekteki commit'lerde sırları engelle
```

```console
$ hushhound history
HIGH settings.py:4:17  GitHub personal access token (classic)
    secret:      ghp_****** (40 chars)
    rule:        github-pat
    commit:      76d2f8dcc800ee02a483e4b4f120535a63fbf656 (Ada, 2026-12-21T14:44:46+03:00)
    fingerprint: 6bb2686d58d8dbc3065050fb

1 finding(s): 1 high, 0 medium, 0 low
```

Çıkış kodları: `0` temiz, `1` sır bulundu, `2` hata. Bulunan sırlar her raporda gizlenir
(`ghp_******`, parolalarda yalnızca `******`); tamamını yalnızca `--no-redact` gösterir. Bayraklar
yoldan önce yazılır: `hushhound history --format json .`

## Kurulum

Linux, macOS ve Windows (64-bit Intel/AMD ve ARM) için hazır dosyalar
[son sürüm sayfasında](https://github.com/shizukaprotect/hushhound/releases/latest). Her dosyanın
SHA-256 özeti `SHA256SUMS` dosyasında, derleme kaynağı da GitHub üzerinden doğrulanabilir
([ayrıntılar](README.md#install)).

**Homebrew** (macOS, Linux):

```sh
brew tap shizukaprotect/hushhound https://github.com/shizukaprotect/hushhound
brew install hushhound
```

**Scoop** (Windows):

```powershell
scoop bucket add hushhound https://github.com/shizukaprotect/hushhound
scoop install hushhound
```

**Go** 1.22+: `go install github.com/shizukaprotect/hushhound@latest`. `history` ve `staged`
komutları için `git` da gerekir.

**Docker** (Linux amd64 ve arm64, git dahil):

```sh
docker run --rm -v "$PWD:/repo" ghcr.io/shizukaprotect/hushhound history
```

## Pre-commit kancası

```sh
hushhound install-hook
```

Kanca yalnızca commit'lenen satırları milisaniyeler içinde tarar ve kendi kurmadığı bir kancanın
üzerine asla yazmaz. Bir commit engellendiğinde iki seçeneğiniz var: sırrı kaldırın ya da gerçekten
sır değilse satıra `hushhound:allow` ekleyin veya `.hushhound.json` dosyasına yazın. Denetimi bir
kereliğine atlamak için: `git commit --no-verify`.

[pre-commit](https://pre-commit.com) aracını kullanıyorsanız `.pre-commit-config.yaml` dosyasına:

```yaml
repos:
  - repo: https://github.com/shizukaprotect/hushhound
    rev: v0.16.0
    hooks:
      - id: hushhound
```

## GitHub Action

[GitHub Marketplace'te](https://github.com/marketplace/actions/hushhound-git-secret-scanner) de var.

```yaml
name: secrets

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write          # yalnızca SARIF yüklemesi için gerekli

jobs:
  hushhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0          # mode: history için tüm geçmiş gerekir

      - uses: shizukaprotect/hushhound@v0
        with:
          mode: history

      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: hushhound.sarif
```

Bulgular pull request üzerinde **not** olarak, iş sayfasında **özet tablo** olarak ve SARIF
yüklemesiyle **Security** sekmesinde uyarı olarak görünür. Girdiler ve sürüm sabitleme için
[İngilizce README](README.md#github-action)'ye bakın.

## Bir sır mı buldunuz?

> [!IMPORTANT]
> **Önce sağlayıcıda iptal edin ya da yenileyin.** Satırı silmek, hatta git geçmişini yeniden
> yazmak bile onu güvenli yapmaz: fork'larda, klonlarda, CI kayıtlarında ve önbelleklerde
> kalmış olabilir; botlar herkese açık depoları dakikalar içinde tarar.

---

<p align="center"><a href="LICENSE">MIT Lisansı</a> · <a href="NOTICE">Notice</a></p>
