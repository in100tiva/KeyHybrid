//go:build linux

package main

import (
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func lerArtefato(t *testing.T, nome string) string {
	t.Helper()
	raw, err := os.ReadFile(nome)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func diretivasDaUnit(t *testing.T, nome string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, linha := range strings.Split(lerArtefato(t, nome), "\n") {
		if chave, valor, ok := strings.Cut(linha, "="); ok && !strings.HasPrefix(linha, "#") {
			out[chave] = append(out[chave], valor)
		}
	}
	return out
}

// O app desktop e o instalador dependem destes caminhos e permissões exatos
func TestUnitDeSistema(t *testing.T) {
	unit := diretivasDaUnit(t, "keyhybrid-sistema.service")
	for chave, quer := range map[string][]string{
		"User":                 {"keyhybrid"},
		"Group":                {"keyhybrid-cli"},
		"StateDirectory":       {"keyhybrid"},
		"StateDirectoryMode":   {"0700"},
		"RuntimeDirectory":     {"keyhybrid"},
		"RuntimeDirectoryMode": {"0750"},
		"ExecStart":            {"/usr/local/lib/keyhybrid/keyhybrid-server serve --http=127.0.0.1:8090"},
		"Environment": {
			"KEYHYBRID_HOME=/var/lib/keyhybrid",
			"KEYHYBRID_REQUIRE_KEK=1",
			"KEYHYBRID_CLI_TOKEN_FILE=/run/keyhybrid/cli.token",
			"KEYHYBRID_UNIX_SOCKET=/run/keyhybrid/gateway.sock",
		},
		"ProtectSystem":         {"strict"},
		"ProtectHome":           {"yes"},
		"PrivateTmp":            {"yes"},
		"PrivateDevices":        {"yes"},
		"CapabilityBoundingSet": {""},
	} {
		if !slices.Equal(unit[chave], quer) {
			t.Errorf("%s = %q, esperado %q", chave, unit[chave], quer)
		}
	}
	if cred := strings.Join(unit["LoadCredentialEncrypted"], ""); cred == "" || !strings.Contains(remedioKEK, "LoadCredentialEncrypted="+cred+" ") {
		t.Errorf("LoadCredentialEncrypted=%q difere do remédio citado pelo servidor: %s", cred, remedioKEK)
	}
	// O endurecimento da unit de usuário vale inteiro aqui
	for chave, quer := range diretivasDaUnit(t, "keyhybrid.service") {
		if slices.Contains([]string{"Description", "ExecStart", "WantedBy"}, chave) {
			continue
		}
		if !slices.Equal(unit[chave], quer) {
			t.Errorf("%s = %q, na unit de usuário é %q", chave, unit[chave], quer)
		}
	}
}

func TestPolicyDoKhVault(t *testing.T) {
	var doc struct {
		Actions []struct {
			ID       string `xml:"id,attr"`
			Message  string `xml:"message"`
			Defaults struct {
				Any      string `xml:"allow_any"`
				Inactive string `xml:"allow_inactive"`
				Active   string `xml:"allow_active"`
			} `xml:"defaults"`
			Annotate []struct {
				Key   string `xml:"key,attr"`
				Value string `xml:",chardata"`
			} `xml:"annotate"`
		} `xml:"action"`
	}
	if err := xml.Unmarshal([]byte(lerArtefato(t, "io.github.in100tiva.keyhybrid.kh-vault.policy")), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Actions) != 1 {
		t.Fatalf("%d actions, esperada 1", len(doc.Actions))
	}
	a := doc.Actions[0]
	if a.ID != "io.github.in100tiva.keyhybrid.kh-vault" || !strings.Contains(a.Message, "TODAS as chaves") {
		t.Errorf("action %q com a mensagem %q", a.ID, a.Message)
	}
	// auth_admin_keep guardaria a senha por minutos: o agente aproveitaria a aprovação do backup anterior
	if d := a.Defaults; d.Any != "auth_admin" || d.Inactive != "auth_admin" || d.Active != "auth_admin" {
		t.Errorf("defaults = %+v, esperado auth_admin nos três", d)
	}
	if len(a.Annotate) != 1 || a.Annotate[0].Key != "org.freedesktop.policykit.exec.path" || a.Annotate[0].Value != "/usr/local/lib/keyhybrid/kh-vault" {
		t.Errorf("annotate = %+v", a.Annotate)
	}
}

func rodarKhVault(t *testing.T, script, entrada string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("/bin/bash", append([]string{script}, args...)...)
	cmd.Stdin = strings.NewReader(entrada)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

// Os programas privilegiados viram dublês: prova os argumentos, o caminho dos segredos e o código de saída, não os privilégios
func TestKhVault(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("como root, o kh-vault de verdade abriria o cofre do serviço")
	}
	for _, args := range [][]string{{}, {"dump", "x"}, {"apply"}, {"apply", "--mode", "tudo"}, {"apply", "--mode", "merge", "x"}} {
		if out, rc := rodarKhVault(t, "kh-vault", "", args...); rc != 2 || !strings.Contains(out, "uso:") {
			t.Errorf("kh-vault %q = %d: %s", args, rc, out)
		}
	}
	if out, rc := rodarKhVault(t, "kh-vault", "", "dump"); rc != 1 || !strings.Contains(out, "root") {
		t.Errorf("sem root = %d: %s", rc, out)
	}

	t.Setenv("HERDADA", "efemera") // o env -i do kh-vault não pode deixar passar
	dir := t.TempDir()
	gravar := func(nome, conteudo string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, nome), []byte(conteudo), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "casa", ".keyhybrid"), 0700); err != nil {
		t.Fatal(err)
	}
	gravar("casa/.keyhybrid/.reveal.token", "token-efemero")
	gravar("setpriv", "#!/bin/bash\necho \"$*\" >> "+dir+"/argumentos\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n")
	gravar("systemd-creds", "#!/bin/bash\necho \"$*\" >> "+dir+"/argumentos\nprintf kek-efemera\n")
	gravar("keyhybrid-server", "#!/bin/bash\necho \"args=$*\"\necho \"kek=$(cat <&$KEYHYBRID_KEK_FD)\"\necho \"entrada=$(cat)\"\nenv >> "+dir+"/argumentos\nexit $(cat "+dir+"/rc)\n")
	gravar("kh-vault", strings.NewReplacer(
		"/usr/bin/setpriv", dir+"/setpriv",
		"/usr/bin/systemd-creds", dir+"/systemd-creds",
		"/usr/local/lib/keyhybrid/keyhybrid-server", dir+"/keyhybrid-server",
		"/var/lib/keyhybrid", dir+"/casa",
		`"$EUID" -eq 0`, `0 -eq 0`,
	).Replace(lerArtefato(t, "kh-vault")))

	for _, c := range []struct {
		args  []string
		rc    string
		saida string
		quer  int
	}{
		{[]string{"dump"}, "0", "args=vault-dump\nkek=kek-efemera\nentrada=token-efemero\n", 0},
		{[]string{"apply", "--mode", "replace", "--dry-run"}, "3", "args=vault-apply --mode replace --dry-run\nkek=kek-efemera\nentrada=token-efemero\n{}\n", 3},
		// 126 e 127 são do pkexec: senha cancelada e sem autorização
		{[]string{"apply", "--mode", "merge"}, "127", "args=vault-apply --mode merge\nkek=kek-efemera\nentrada=token-efemero\n{}\n", 1},
	} {
		gravar("rc", c.rc)
		if out, rc := rodarKhVault(t, filepath.Join(dir, "kh-vault"), "{}", c.args...); rc != c.quer || out != c.saida {
			t.Errorf("kh-vault %q = %d, esperado %d:\n%s", c.args, rc, c.quer, out)
		}
	}
	argumentos := lerArtefato(t, filepath.Join(dir, "argumentos"))
	for _, quer := range []string{
		"--reuid=keyhybrid --regid=keyhybrid-cli --clear-groups --no-new-privs -- /usr/bin/cat ",
		"--reuid=keyhybrid --regid=keyhybrid-cli --clear-groups --no-new-privs -- " + dir + "/keyhybrid-server vault-dump\n",
		"decrypt --name=master.key /etc/credstore.encrypted/keyhybrid-master.key -\n",
		"KEYHYBRID_HOME=" + dir + "/casa\n",
		"KEYHYBRID_REQUIRE_KEK=1\n",
	} {
		if !strings.Contains(argumentos, quer) {
			t.Errorf("falta %q em:\n%s", quer, argumentos)
		}
	}
	if strings.Contains(argumentos, "efemer") {
		t.Errorf("segredo em argumento ou ambiente de processo:\n%s", argumentos)
	}

	// Sem KEK ou sem token, para antes de chamar o servidor
	gravar("systemd-creds", "#!/bin/bash\nexit 1\n")
	if out, rc := rodarKhVault(t, filepath.Join(dir, "kh-vault"), "", "dump"); rc != 1 || !strings.Contains(out, "a KEK de") || strings.Contains(out, "args=") {
		t.Errorf("sem KEK = %d: %s", rc, out)
	}
	gravar("casa/.keyhybrid/.reveal.token", "")
	if out, rc := rodarKhVault(t, filepath.Join(dir, "kh-vault"), "", "dump"); rc != 1 || !strings.Contains(out, "token de revelação do serviço ausente") || strings.Contains(out, "args=") {
		t.Errorf("sem token = %d: %s", rc, out)
	}
}
