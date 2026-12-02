//go:build !windows

package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// O ambiente do operador não vaza para os testes: token de uso e trava da KEK começam zerados
func init() {
	_ = os.Unsetenv("KEYHYBRID_CLI_TOKEN_FILE")
	_ = os.Unsetenv("KEYHYBRID_REQUIRE_KEK")
}

// Permissão do arquivo; falha o teste se ele não existir
func permDe(t *testing.T, caminho string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(caminho)
	if err != nil {
		t.Fatalf("stat %s: %v", caminho, err)
	}
	return fi.Mode().Perm()
}

// KEK de teste em $CREDENTIALS_DIRECTORY/master.key, como o systemd-creds entrega
func kekNoDiretorio(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	kek := hex.EncodeToString(bytes.Repeat([]byte{0x3C}, 32)) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "master.key"), []byte(kek), 0400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
}

// Modo serviço com o chaveiro falso DISPONÍVEL: o código tem de ignorá-lo; conta as consultas
func modoServico(t *testing.T) (*chaveiroFalso, *int) {
	t.Helper()
	c := chaveiroDoTeste(t, true)
	consultas := 0
	chaveiroExiste = func() bool { consultas++; return true } // o Cleanup do chaveiroDoTeste restaura
	t.Setenv("KEYHYBRID_REQUIRE_KEK", "1")
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir()) // credencial sumiu: diretório sem master.key
	t.Setenv("KEYHYBRID_KEK_FD", "")
	return c, &consultas
}

// Sem a credencial o serviço não sobe: erro alto, nenhuma chave criada e o chaveiro intocado
func TestKEKObrigatoriaSemCredencialFalhaAlto(t *testing.T) {
	c, consultas := modoServico(t)
	dir := t.TempDir()
	k, err := loadOrCreateMasterKey(dir)
	if err == nil || k != nil || !strings.Contains(err.Error(), "KEYHYBRID_REQUIRE_KEK") {
		t.Fatalf("chave %d bytes, erro %v; esperava falha citando KEYHYBRID_REQUIRE_KEK", len(k), err)
	}
	if chaveNoDisco(dir) {
		t.Fatal("deixou arquivo de chave no disco")
	}
	if *consultas != 0 || c.gets != 0 || c.sets != 0 || len(c.itens) != 0 {
		t.Fatalf("consultas %d, gets %d, sets %d, itens %d; esperava o chaveiro intocado", *consultas, c.gets, c.sets, len(c.itens))
	}
}

// Com a KEK, a chave mestra sai selada por ela mesmo com o chaveiro disponível
func TestKEKObrigatoriaIgnoraChaveiro(t *testing.T) {
	c, consultas := modoServico(t)
	kekNoDiretorio(t)
	dir := t.TempDir()
	k1, err := loadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, ".master.key.wrapped"))
	if !bytes.HasPrefix(data, marcadorKEK) || bytes.Contains(data, k1) {
		t.Fatalf("arquivo = %q, esperava envelope KEK sem a chave em claro", data)
	}
	k2, err := loadOrCreateMasterKey(dir)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("segunda abertura: erro %v, chave igual %v", err, bytes.Equal(k1, k2))
	}
	// Reabertura sem KEK: recusa citando a trava e deixa o envelope como estava
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir())
	_, err = loadOrCreateMasterKey(dir)
	if err == nil || !strings.Contains(err.Error(), "KEYHYBRID_REQUIRE_KEK") {
		t.Fatalf("sem KEK: erro = %v; esperava recusa citando KEYHYBRID_REQUIRE_KEK", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, ".master.key.wrapped")); !bytes.Equal(got, data) {
		t.Fatal("envelope mudou sem a KEK")
	}
	if *consultas != 0 || c.gets != 0 || c.sets != 0 {
		t.Fatalf("consultas %d, gets %d, sets %d; esperava o chaveiro intocado", *consultas, c.gets, c.sets)
	}
}

// O serviço recusa cofre do chaveiro e chave em claro sem KEK ou sem poder gravar selada
func TestKEKObrigatoriaRecusaChaveiroEClaro(t *testing.T) {
	t.Run("marcador", func(t *testing.T) {
		c, _ := modoServico(t)
		kekNoDiretorio(t)
		dir := t.TempDir()
		wp := filepath.Join(dir, ".master.key.wrapped")
		if err := os.WriteFile(wp, marcadorChaveiro, 0600); err != nil {
			t.Fatal(err)
		}
		_, err := loadOrCreateMasterKey(dir)
		if err == nil || !strings.Contains(err.Error(), "KEYHYBRID_REQUIRE_KEK") {
			t.Fatalf("erro = %v; esperava recusa citando KEYHYBRID_REQUIRE_KEK", err)
		}
		if c.gets != 0 {
			t.Fatalf("%d leituras no chaveiro; esperava nenhuma", c.gets)
		}
		if got, _ := os.ReadFile(wp); !bytes.Equal(got, marcadorChaveiro) {
			t.Fatalf("arquivo mudou para %q", got)
		}
	})
	t.Run("claro sem KEK", func(t *testing.T) {
		modoServico(t)
		dir := t.TempDir()
		legado := gravarLegado(t, dir)
		_, err := loadOrCreateMasterKey(dir)
		if err == nil || !strings.Contains(err.Error(), "KEYHYBRID_REQUIRE_KEK") {
			t.Fatalf("erro = %v; esperava recusa citando KEYHYBRID_REQUIRE_KEK", err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, ".master.key.wrapped")); !bytes.Equal(got, legado) {
			t.Fatalf("arquivo legado mudou para %q", got)
		}
	})
	t.Run("claro com KEK", func(t *testing.T) {
		c, _ := modoServico(t)
		kekNoDiretorio(t)
		dir := t.TempDir()
		legado := gravarLegado(t, dir)
		k, err := loadOrCreateMasterKey(dir)
		if err != nil || !bytes.Equal(k, legado) {
			t.Fatalf("erro %v, chave igual %v; esperava a chave legada", err, bytes.Equal(k, legado))
		}
		data, _ := os.ReadFile(filepath.Join(dir, ".master.key.wrapped"))
		if !bytes.HasPrefix(data, marcadorKEK) {
			t.Fatalf("arquivo = %q, esperava envelope KEK", data)
		}
		k2, err := loadOrCreateMasterKey(dir)
		if err != nil || !bytes.Equal(k2, legado) {
			t.Fatalf("reabertura: erro %v, chave igual %v", err, bytes.Equal(k2, legado))
		}
		if c.sets != 0 {
			t.Fatal("gravou no chaveiro")
		}
	})
	t.Run("claro com gravação falhando", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignora a permissão do diretório")
		}
		modoServico(t)
		kekNoDiretorio(t)
		dir := t.TempDir()
		legado := gravarLegado(t, dir)
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
		_, err := loadOrCreateMasterKey(dir)
		if err == nil || !strings.Contains(err.Error(), "KEYHYBRID_REQUIRE_KEK") {
			t.Fatalf("erro = %v; esperava recusa citando KEYHYBRID_REQUIRE_KEK", err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, ".master.key.wrapped")); !bytes.Equal(got, legado) {
			t.Fatalf("arquivo legado mudou para %q", got)
		}
	})
	t.Run("valor não reconhecido", func(t *testing.T) {
		c, _ := modoServico(t)
		t.Setenv("KEYHYBRID_REQUIRE_KEK", "sim")
		dir := t.TempDir()
		_, err := loadOrCreateMasterKey(dir)
		if err == nil || !strings.Contains(err.Error(), "KEYHYBRID_REQUIRE_KEK") {
			t.Fatalf("erro = %v; esperava falha citando KEYHYBRID_REQUIRE_KEK", err)
		}
		if chaveNoDisco(dir) {
			t.Fatal("deixou arquivo de chave no disco")
		}
		if c.sets != 0 {
			t.Fatalf("%d gravações no chaveiro; esperava nenhuma", c.sets)
		}
		dir2 := t.TempDir()
		legado := gravarLegado(t, dir2)
		_, err = loadOrCreateMasterKey(dir2)
		if err == nil || !strings.Contains(err.Error(), "KEYHYBRID_REQUIRE_KEK") {
			t.Fatalf("legado: erro = %v; esperava falha citando KEYHYBRID_REQUIRE_KEK", err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir2, ".master.key.wrapped")); !bytes.Equal(got, legado) {
			t.Fatalf("arquivo legado mudou para %q", got)
		}
	})
}

// O token de uso vai para o caminho do serviço com 0640; o de revelação segue 0600 no KEYHYBRID_HOME
func TestTokenDeUsoNoArquivoDoServico(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KEYHYBRID_HOME", home)
	t.Setenv("KEYHYBRID_FORCE_TOKEN", "")
	arq := filepath.Join(t.TempDir(), "run", "cli.token")
	if err := os.MkdirAll(filepath.Dir(arq), 0750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYHYBRID_CLI_TOKEN_FILE", arq)

	if cliTokenPath() != arq {
		t.Fatalf("cliTokenPath() = %q, esperava %q", cliTokenPath(), arq)
	}
	tok := loadOrCreateCLIToken()
	if p := permDe(t, arq); p != 0640 {
		t.Fatalf("token de uso: permissão %v; esperava 0640", p)
	}
	if raw, _ := os.ReadFile(arq); string(raw) != tok {
		t.Fatal("conteúdo do arquivo difere do token devolvido")
	}
	if b, err := hex.DecodeString(tok); err != nil || len(b) != 32 {
		t.Fatalf("token %q não tem 32 bytes em hex", tok)
	}
	loadOrCreateRevealToken()
	if filepath.Dir(revealTokenPath()) != filepath.Join(home, ".keyhybrid") {
		t.Fatalf("token de revelação fora do KEYHYBRID_HOME: %s", revealTokenPath())
	}
	if p := permDe(t, revealTokenPath()); p != 0600 {
		t.Fatalf("token de revelação: permissão %v; esperava 0600", p)
	}
	// Token de uso apontando para dentro do KEYHYBRID_HOME: recusado, e o de revelação fica como estava
	antes, _ := os.ReadFile(revealTokenPath())
	err := gravarTokenDoGrupo(revealTokenPath(), strings.Repeat("cd", 32))
	if err == nil || !strings.Contains(err.Error(), "KEYHYBRID_CLI_TOKEN_FILE") {
		t.Fatalf("erro = %v; esperava recusa citando KEYHYBRID_CLI_TOKEN_FILE", err)
	}
	if got, _ := os.ReadFile(revealTokenPath()); !bytes.Equal(got, antes) {
		t.Fatal("token de revelação mudou")
	}
	// O mesmo destino por caminho relativo também é recusado
	t.Chdir(filepath.Join(home, ".keyhybrid"))
	if err := gravarTokenDoGrupo(filepath.Base(revealTokenPath()), strings.Repeat("cd", 32)); err == nil || !strings.Contains(err.Error(), "KEYHYBRID_CLI_TOKEN_FILE") {
		t.Fatalf("caminho relativo: erro = %v; esperava recusa", err)
	}
	if got, _ := os.ReadFile(revealTokenPath()); !bytes.Equal(got, antes) {
		t.Fatal("token de revelação mudou pelo caminho relativo")
	}
	if p := permDe(t, revealTokenPath()); p != 0600 {
		t.Fatalf("token de revelação: permissão %v; esperava 0600", p)
	}
	if _, err := os.Stat(filepath.Join(home, ".keyhybrid", ".cli.token")); err == nil {
		t.Fatal("token de uso também gravado no KEYHYBRID_HOME")
	}
	tok2 := loadOrCreateCLIToken()
	if tok2 == tok {
		t.Fatal("rotação devolveu o mesmo token")
	}
	if p := permDe(t, arq); p != 0640 {
		t.Fatalf("após rotação: permissão %v; esperava 0640", p)
	}

	// Ramo forçado: arquivo que ainda não existe, para provar o chmod depois do create
	force := strings.Repeat("ab", 32)
	arq2 := filepath.Join(t.TempDir(), "run2", "cli.token")
	if err := os.MkdirAll(filepath.Dir(arq2), 0750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYHYBRID_CLI_TOKEN_FILE", arq2)
	t.Setenv("KEYHYBRID_FORCE_TOKEN", force)
	if got := loadOrCreateCLIToken(); got != force {
		t.Fatalf("token forçado = %q", got)
	}
	if p := permDe(t, arq2); p != 0640 {
		t.Fatalf("token forçado: permissão %v; esperava 0640", p)
	}

	// Link plantado no caminho do token: o alvo fica intacto e o token sai como arquivo regular 0640
	t.Setenv("KEYHYBRID_FORCE_TOKEN", "")
	alvo := filepath.Join(t.TempDir(), "alvo")
	if err := os.WriteFile(alvo, []byte("intacto"), 0600); err != nil {
		t.Fatal(err)
	}
	arq3 := filepath.Join(t.TempDir(), "run3", "cli.token")
	if err := os.MkdirAll(filepath.Dir(arq3), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(alvo, arq3); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYHYBRID_CLI_TOKEN_FILE", arq3)
	tok3 := loadOrCreateCLIToken()
	if got, _ := os.ReadFile(alvo); string(got) != "intacto" {
		t.Fatalf("alvo do link mudou para %q", got)
	}
	if fi, err := os.Lstat(arq3); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0640 {
		t.Fatalf("token no caminho do link: erro %v; esperava arquivo regular 0640", err)
	}
	if raw, _ := os.ReadFile(arq3); string(raw) != tok3 {
		t.Fatal("conteúdo do arquivo difere do token devolvido")
	}

	// Sem a variável, o token de uso volta ao KEYHYBRID_HOME com 0600
	t.Setenv("KEYHYBRID_CLI_TOKEN_FILE", "")
	t.Setenv("KEYHYBRID_FORCE_TOKEN", "")
	loadOrCreateCLIToken()
	padrao := filepath.Join(home, ".keyhybrid", ".cli.token")
	if p := permDe(t, padrao); p != 0600 {
		t.Fatalf("token sem variável: permissão %v; esperava 0600", p)
	}
}
