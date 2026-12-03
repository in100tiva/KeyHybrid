//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Carrega install_linux.sh com source e roda só a chamada dada; o ambiente é limitado e a casa é temporária
func funcaoDoInstalador(t *testing.T, chamada string, args ...string) (string, int) {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("..", "..", "install_linux.sh"))
	if err != nil {
		t.Fatal(err)
	}
	falsos := t.TempDir()
	// Comandos com efeito saem com 97: se a guarda do source regredir, nada privilegiado roda
	for _, nome := range []string{"sudo", "apt-get", "curl", "systemctl", "pkill", "go", "pnpm", "secret-tool", "pkcheck"} {
		if err := os.WriteFile(filepath.Join(falsos, nome), []byte("#!/bin/sh\nexit 97\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("/bin/bash", append([]string{"-c", `source "$1" || exit 98; shift; ` + chamada, "_", script}, args...)...)
	cmd.Env = []string{"PATH=" + falsos + ":/usr/bin:/bin", "LC_ALL=C", "HOME=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func TestInstaladorCarregadoNaoRoda(t *testing.T) {
	out, rc := funcaoDoInstalador(t, "echo carregado")
	if rc != 0 || out != "carregado\n" {
		t.Errorf("rc=%d, saída %q: ao ser carregado, o instalador só pode definir funções", rc, out)
	}
}

func TestInstaladorArgumentos(t *testing.T) {
	const chamada = `ler_argumentos "$@" || exit $?; echo "sistema=$SISTEMA versao=$VERSAO"`
	for _, c := range []struct {
		args  []string
		rc    int
		saida string
	}{
		{nil, 0, "sistema=0 versao=\n"},
		{[]string{"--sistema", "--versao", "v1.2.3"}, 0, "sistema=1 versao=v1.2.3\n"},
		{[]string{"--sistema", "--versao", "v1.2.3-rc.1"}, 0, "sistema=1 versao=v1.2.3-rc.1\n"},
		{[]string{"--versao", "v0.4.0-rc.1", "--sistema"}, 0, "sistema=1 versao=v0.4.0-rc.1\n"},
		{[]string{"--sistema"}, 2, ""},
		{[]string{"--sistema", "--versao"}, 2, ""},
		{[]string{"--sistema", "--versao", "1.2.3"}, 2, ""},
		{[]string{"--sistema", "--versao", "v1.2.3;rm"}, 2, ""},
		{[]string{"--sistema", "--versao", "v0.4.0/../x"}, 2, ""},
		{[]string{"--sistema", "--versao", "v1.2.3", "extra"}, 2, ""},
		{[]string{"--sistema", "--versao", "v1.2.3\n"}, 2, ""},
		{[]string{"--versao", "v1.2.3"}, 2, ""},
		{[]string{"--help"}, 2, ""},
	} {
		out, rc := funcaoDoInstalador(t, chamada, c.args...)
		if rc != c.rc || (c.rc == 0 && out != c.saida) || (c.rc == 2 && !strings.Contains(out, "uso:")) {
			t.Errorf("%q = %d: %q, esperado rc %d", c.args, rc, out, c.rc)
		}
	}
}

func TestInstaladorConfereSHA256SUMS(t *testing.T) {
	dir := t.TempDir()
	// Grava o arquivo da release e devolve a linha que o SHA256SUMS.txt traria para ele
	linha := func(nome, conteudo string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, nome), []byte(conteudo), 0600); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte(conteudo))
		return hex.EncodeToString(h[:]) + "  " + nome + "\n"
	}
	quatro := []string{"keyhybrid-server-linux-amd64", "kh-vault", "keyhybrid-sistema.service", "io.github.in100tiva.keyhybrid.kh-vault.policy"}
	srv := linha(quatro[0], "servidor-efemero")
	vault := linha("kh-vault", "cofre-efemero")
	unit := linha(quatro[2], "unit-efemera")
	policy := linha(quatro[3], "policy-efemera")
	deb := strings.Repeat("0", 64) + "  KeyHybrid_0.4.0_amd64.deb\n"
	completo := srv + vault + unit + policy + deb
	hashVault := vault[:64]
	for _, c := range []struct {
		nome       string
		sums       string
		args       []string
		quer       string
		rcEsperado int
	}{
		{"release conferida", completo, quatro, "", 0},
		{"hash zerado do kh-vault", srv + strings.Repeat("0", 64) + "  kh-vault\n" + unit + policy + deb, quatro, "conferência pelo SHA256SUMS.txt falhou", 1},
		{"release sem a linha do kh-vault", srv + unit + policy + deb, quatro, "para kh-vault (esperada 1)", 1},
		{"linha do kh-vault duplicada", srv + vault + vault + unit + policy + deb, quatro, "traz 2 linhas", 1},
		{"nome com sufixo", srv + hashVault + "  kh-vault.bak\n" + unit + policy + deb, quatro, "esperada 1", 1},
		{"asterisco antes do nome", srv + hashVault + " *kh-vault\n" + unit + policy + deb, quatro, "esperada 1", 1},
		{"fim de linha CRLF", srv + hashVault + "  kh-vault\r\n" + unit + policy + deb, quatro, "esperada 1", 1},
		{"só o .deb, que não está no disco", completo, []string{"KeyHybrid_0.4.0_amd64.deb"}, "falhou", 1},
	} {
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.txt"), []byte(c.sums), 0600); err != nil {
			t.Fatal(err)
		}
		out, rc := funcaoDoInstalador(t, `conferir_sha256sums "$@"`, append([]string{dir}, c.args...)...)
		if rc != c.rcEsperado || !strings.Contains(out, c.quer) {
			t.Errorf("%s: rc=%d saída %q, esperado rc %d com %q", c.nome, rc, out, c.rcEsperado, c.quer)
		}
	}
	// Sem o SHA256SUMS.txt a conferência não pode passar
	if err := os.Remove(filepath.Join(dir, "SHA256SUMS.txt")); err != nil {
		t.Fatal(err)
	}
	if _, rc := funcaoDoInstalador(t, `conferir_sha256sums "$@"`, append([]string{dir}, quatro...)...); rc != 1 {
		t.Errorf("sem SHA256SUMS.txt: rc=%d, esperado 1", rc)
	}
}

func TestInstaladorDecideMigracao(t *testing.T) {
	casa := t.TempDir()
	agora := time.Now().Unix()
	pb := filepath.Join(casa, ".keyhybrid", "pb_data", "data.db")
	// Token de revelação do cofre antigo, o mesmo que decidir_migracao confere
	token := revelacaoEm(casa)
	arquivo := filepath.Join(t.TempDir(), "antigo.khvault")
	khvault := []byte("KHVAULT\x00corpo-efemero")
	gravar := func(caminho string, conteudo []byte, quando int64) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(caminho), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(caminho, conteudo, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(caminho, time.Unix(quando, 0), time.Unix(quando, 0)); err != nil {
			t.Fatal(err)
		}
	}
	confere := func(nome, backup, quer string, rcQuer int) {
		t.Helper()
		out, rc := funcaoDoInstalador(t, `decidir_migracao "$1" "$2" "$3"`, casa, backup, fmt.Sprint(agora))
		if rc != rcQuer || !strings.Contains(out, quer) {
			t.Errorf("%s: rc=%d saída %q, esperado rc %d com %q", nome, rc, out, rcQuer, quer)
		}
	}

	confere("sem cofre antigo", arquivo, "nada", 0)
	gravar(filepath.Join(casa, ".keyhybrid", ".master.key.wrapped"), []byte("marcador-efemero"), agora)
	confere("chave mestra sem o cofre no home", arquivo, "cofre não está em", 1)
	gravar(pb, []byte("sqlite-efemero"), agora)
	confere("sem token", arquivo, "token de revelação antigo ausente", 1)
	gravar(token, nil, agora)
	confere("token vazio", arquivo, "token de revelação antigo ausente", 1)
	gravar(token, []byte("token-efemero"), agora)
	confere("sem backup", "", "faça agora um backup", 1)
	confere("backup é um diretório", t.TempDir(), "faça agora um backup", 1)
	gravar(arquivo, []byte("CABECALHO-ERRADO"), agora)
	confere("cabeçalho inválido", arquivo, "cabeçalho inválido", 1)
	gravar(arquivo, []byte("KHVAULT\x01corpo"), agora)
	confere("cabeçalho de outra versão", arquivo, "cabeçalho inválido", 1)
	gravar(arquivo, khvault, agora)
	confere("backup recente", arquivo, "migrar", 0)
	gravar(arquivo, khvault, agora-23*3600)
	confere("backup de 23 h", arquivo, "migrar", 0)
	gravar(arquivo, khvault, agora-24*3600)
	confere("backup de 24 h", arquivo, "menos de 24 h", 1)
	gravar(arquivo, khvault, agora+3600)
	confere("backup no futuro", arquivo, "menos de 24 h", 1)
	gravar(arquivo, khvault, agora-30*24*3600)
	link := filepath.Join(t.TempDir(), "link.khvault")
	if err := os.Symlink(arquivo, link); err != nil {
		t.Fatal(err)
	}
	confere("link para backup de 30 dias", link, "menos de 24 h", 1)
}
