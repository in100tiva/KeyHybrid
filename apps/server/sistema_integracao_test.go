//go:build linux

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Só os números importam: os usuários não precisam existir em /etc/passwd
const (
	uidServico = 990
	gidCLI     = 991
	uidDesktop = 1000
)

// Quem roda o binário real: ambiente explícito (nada do root vaza) e KEK no fd 3, como no serviço de sistema
type quemRoda struct {
	uid, gid uint32
	grupos   []uint32
	home     string
	kek      string
	env      []string
}

func (q quemRoda) comando(t *testing.T, prog string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(prog, args...)
	cmd.Dir = q.home
	// sem PATH de propósito: no primeiro boot o PocketBase chama xdg-open, e assim ele não acha o programa
	cmd.Env = append([]string{"LC_ALL=C", "HOME=" + q.home}, q.env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: q.uid, Gid: q.gid, Groups: q.grupos}}
	if q.kek != "" {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		_, _ = w.WriteString(q.kek)
		_ = w.Close()
		cmd.ExtraFiles = []*os.File{r}
		cmd.Env = append(cmd.Env, "KEYHYBRID_KEK_FD=3")
	}
	return cmd
}

// Roda até o fim, com teto de 10 s; o teto estourado falha o teste
func (q quemRoda) rodar(t *testing.T, stdin, prog string, args ...string) (stdout, stderr string, codigo int) {
	t.Helper()
	var out, errb bytes.Buffer
	cmd := q.comando(t, prog, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &out, &errb
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s %v: %v", prog, args, err)
	}
	teto := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
	_ = cmd.Wait()
	if !teto.Stop() {
		t.Fatalf("%s %v passou de 10 s: %s", prog, args, errb.String())
	}
	return out.String(), errb.String(), cmd.ProcessState.ExitCode()
}

// O mesmo que rodar, para o que tem de dar certo
func (q quemRoda) ok(t *testing.T, stdin, prog string, args ...string) string {
	t.Helper()
	out, errb, codigo := q.rodar(t, stdin, prog, args...)
	if codigo != 0 {
		t.Fatalf("%s %v saiu com %d: %s", prog, args, codigo, errb)
	}
	return out
}

// 0755 de propósito: a barreira tem de vir das permissões que o servidor grava, não das que o teste cria
func pastaDe(t *testing.T, raiz, nome string, uid, gid int) string {
	t.Helper()
	dir := filepath.Join(raiz, nome)
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	return dir
}

func revelacaoEm(home string) string {
	return filepath.Join(home, ".keyhybrid", filepath.Base(revealTokenPath()))
}

func requisitar(t *testing.T, metodo, url, token, corpo string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(metodo, url, strings.NewReader(corpo))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-KeyHybrid-Token", token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// Binário real com os uids do serviço de sistema (#84). Troca de uid exige root: só roda no passo próprio do CI
func TestSeparacaoDeUsuario(t *testing.T) {
	if os.Getenv("KEYHYBRID_TESTE_SEPARACAO") != "1" {
		t.Skip("precisa de root: roda no CI com KEYHYBRID_TESTE_SEPARACAO=1")
	}
	bin := os.Getenv("KEYHYBRID_TESTE_BIN")
	if os.Geteuid() != 0 || !filepath.IsAbs(bin) {
		t.Fatalf("uid %d, KEYHYBRID_TESTE_BIN=%q; exige root e o caminho absoluto do keyhybrid-server", os.Geteuid(), bin)
	}
	old := syscall.Umask(0o022) // não tira leitura de ninguém: só o modo que o servidor pede protege
	t.Cleanup(func() { syscall.Umask(old) })
	raiz, err := os.MkdirTemp("", "kh-separacao-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(raiz) })
	if err := os.Chmod(raiz, 0755); err != nil {
		t.Fatal(err)
	}

	svc := pastaDe(t, raiz, "servico", uidServico, gidCLI)
	cliToken := filepath.Join(pastaDe(t, raiz, "run", uidServico, gidCLI), "cli.token")
	desk := pastaDe(t, raiz, "desktop", uidDesktop, uidDesktop)
	ln, err := net.Listen("tcp", "127.0.0.1:0") // porta livre: nunca a 8090
	if err != nil {
		t.Fatal(err)
	}
	endereco := ln.Addr().String()
	_ = ln.Close()
	gw := "http://" + endereco

	servico := quemRoda{uid: uidServico, gid: gidCLI, home: svc, kek: hex.EncodeToString(bytes.Repeat([]byte{0x5A}, 32)),
		env: []string{"KEYHYBRID_HOME=" + svc, "KEYHYBRID_REQUIRE_KEK=1", "KEYHYBRID_CLI_TOKEN_FILE=" + cliToken, "KH_GATEWAY=" + gw}}
	agente := quemRoda{uid: uidDesktop, gid: uidDesktop, grupos: []uint32{gidCLI}, home: desk, env: []string{"KH_GATEWAY=" + gw}}

	t.Run("sem-kek", func(t *testing.T) {
		q := servico
		q.kek, q.home = "", pastaDe(t, raiz, "sem-kek", uidServico, gidCLI)
		q.env = []string{"KEYHYBRID_HOME=" + q.home, "KEYHYBRID_REQUIRE_KEK=1"}
		_, errb, codigo := q.rodar(t, "", bin, "serve", "--http="+endereco)
		if codigo == 0 || !strings.Contains(errb, "KEYHYBRID_REQUIRE_KEK") {
			t.Fatalf("saiu com %d: %s; esperava falha citando KEYHYBRID_REQUIRE_KEK", codigo, errb)
		}
		if chaveNoDisco(filepath.Join(q.home, ".keyhybrid")) {
			t.Fatal("deixou chave mestra no disco")
		}
	})

	var saida bytes.Buffer
	srv := servico.comando(t, bin, "serve", "--http="+endereco)
	srv.Stdout, srv.Stderr = &saida, &saida
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	parar := func() { _ = srv.Process.Kill(); _ = srv.Wait() }
	t.Cleanup(parar)
	for fim := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if res, err := http.Get(gw + "/api/health"); err == nil {
			_ = res.Body.Close()
			break
		}
		if time.Now().After(fim) {
			parar()
			t.Fatalf("o serviço não respondeu em 20 s: %s", saida.String())
		}
	}

	token := ""
	t.Run("leitura", func(t *testing.T) {
		for _, arq := range []string{
			filepath.Join(svc, ".keyhybrid", "pb_data", "data.db"),
			filepath.Join(svc, ".keyhybrid", ".master.key.wrapped"),
			revelacaoEm(svc),
		} {
			if _, err := os.Stat(arq); err != nil {
				t.Fatalf("o serviço não criou o arquivo: %v", err)
			}
			if _, errb, codigo := agente.rodar(t, "", "/bin/cat", arq); codigo == 0 || !strings.Contains(errb, "Permission denied") {
				t.Errorf("cat %s saiu com %d: %s; esperava Permission denied", arq, codigo, errb)
			}
		}
		token = agente.ok(t, "", "/bin/cat", cliToken)
		foraDoGrupo := agente
		foraDoGrupo.grupos = nil
		if _, errb, codigo := foraDoGrupo.rodar(t, "", "/bin/cat", cliToken); codigo == 0 || !strings.Contains(errb, "Permission denied") {
			t.Errorf("token de uso fora do grupo: saiu com %d: %s; esperava Permission denied", codigo, errb)
		}
	})

	// Antes da migração, com o cofre vazio: nenhuma chamada chega a um provedor
	t.Run("http", func(t *testing.T) {
		for _, c := range []struct {
			metodo, rota, token, corpo string
			quer                       int // 0 = autorizado: qualquer coisa menos 401 e 403
		}{
			{"GET", "/api/keyhybrid/keys", token, "", 200},
			{"GET", "/proxy/ausente/x", "", "", 401},
			{"GET", "/proxy/ausente/x", token, "", 0},
			{"POST", "/v1/chat/completions", "", `{"model":"m","messages":[]}`, 401},
			{"POST", "/v1/chat/completions", token, `{"model":"m","messages":[]}`, 0},
			{"POST", "/api/keyhybrid/reveal", token, `{"aliases":["x"]}`, 401},
			{"POST", "/api/keyhybrid/tokens", token, `{"name":"x","scopes":["reveal"]}`, 403},
		} {
			got, corpo := requisitar(t, c.metodo, gw+c.rota, c.token, c.corpo)
			if (c.quer != 0 && got != c.quer) || (c.quer == 0 && (got == 401 || got == 403)) {
				t.Errorf("%s %s (com token: %v) = %d: %s; esperava %d", c.metodo, c.rota, c.token != "", got, corpo, c.quer)
			}
		}
	})

	t.Run("migracao", func(t *testing.T) {
		// Cofre antigo do desktop, com um registro legado e KEK própria
		velho := quemRoda{uid: uidDesktop, gid: uidDesktop, home: pastaDe(t, raiz, "velho", uidDesktop, uidDesktop), kek: hex.EncodeToString(bytes.Repeat([]byte{0x3C}, 32))}
		velho.env = []string{"KEYHYBRID_HOME=" + velho.home}
		t.Setenv("KEYHYBRID_REQUIRE_KEK", "1")
		kekNoDiretorio(t) // a mesma KEK 0x3C
		app := abrirVaultEm(t, velho.home)
		aplicar(t, app, "replace", entradaIA("Minha-IA", segredoIA, true), entradaServico("API-Clientes", "segredo-svc-123456"))
		salvarRegistroLegado(t, app)
		if err := app.ResetBootstrapState(); err != nil {
			t.Fatal(err)
		}
		tokVelho := rotacionarToken(revelacaoEm(velho.home)) + "\n"
		if err := filepath.WalkDir(velho.home, func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return os.Lchown(p, uidDesktop, uidDesktop)
		}); err != nil {
			t.Fatal(err)
		}

		cru := velho.ok(t, tokVelho, bin, "vault-dump")
		rev, err := os.ReadFile(revelacaoEm(svc))
		if err != nil {
			t.Fatal(err)
		}
		tokSvc := string(rev) + "\n"
		servico.ok(t, tokSvc+cru, bin, "vault-apply", "--mode", "merge")
		var rep applyReport
		previa := servico.ok(t, tokSvc+cru, bin, "vault-apply", "--mode", "merge", "--dry-run")
		if err := json.Unmarshal([]byte(previa), &rep); err != nil || len(rep.Added) != 0 || len(rep.Conflicts) != 3 {
			t.Fatalf("segundo merge = %s (%v); esperava 0 novas e 3 conflitos", previa, err)
		}

		// Referência: o mesmo dump passado por um terceiro cofre
		var doc vaultDoc
		if err := json.Unmarshal([]byte(cru), &doc); err != nil {
			t.Fatal(err)
		}
		ref := abrirVaultEm(t, t.TempDir())
		aplicar(t, ref, "merge", doc.Entries...)
		migrado := strings.TrimSpace(servico.ok(t, tokSvc, bin, "vault-dump"))
		conferirSegredosMigrados(t, migrado)
		if migrado != dumpJSON(t, ref) {
			t.Fatalf("cofre do serviço difere da ida e volta: %s", migrado)
		}
		if migrado == strings.TrimSpace(cru) {
			t.Fatal("dump cru igual ao migrado: o registro legado não exercitou a normalização")
		}
	})

	t.Run("clientes", func(t *testing.T) {
		dir := pastaDe(t, desk, ".keyhybrid", uidDesktop, uidDesktop)
		if err := os.Symlink(cliToken, filepath.Join(dir, ".cli.token")); err != nil {
			t.Fatal(err)
		}
		if out := agente.ok(t, "", bin, "list"); !strings.Contains(out, "Minha-IA") {
			t.Errorf("kh list = %q; esperava o alias migrado", out)
		}
		_, errb, codigo := agente.rodar(t, "", bin, "run", "-e", "X=Minha-IA", "--", "/bin/true")
		if codigo == 0 || !strings.Contains(errb, "token de revelação ausente") {
			t.Errorf("kh run saiu com %d: %s; esperava token de revelação ausente", codigo, errb)
		}
	})

	t.Run("token-reveal-documentado", func(t *testing.T) {
		rev, err := os.ReadFile(revelacaoEm(svc))
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"token", "create", "--name", "cais", "--scopes", "reveal"}
		if out := servico.ok(t, string(rev)+"\n", bin, args...); !strings.Contains(out, "token: "+scopedTokenPrefix) {
			t.Errorf("kh token create não devolveu um token escopado: %q", out)
		}
		q := servico
		q.env = []string{"KEYHYBRID_HOME=" + svc, "KH_GATEWAY=" + gw}
		_, errb, codigo := q.rodar(t, string(rev)+"\n", bin, args...)
		if codigo == 0 || !strings.Contains(errb, "token local ausente") {
			t.Errorf("sem KEYHYBRID_CLI_TOKEN_FILE saiu com %d: %s; esperava token local ausente", codigo, errb)
		}
	})
}
