//go:build !windows

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/zalando/go-keyring"
)

// No Linux a chave mestra mora no chaveiro do sistema (Secret Service) e o
// .master.key.wrapped guarda só este marcador, sem nada secreto (#40).
// Em ambiente headless sem Secret Service, pode ser selada por KEK externa
// ($CREDENTIALS_DIRECTORY/master.key ou KEYHYBRID_KEK_FD) com o prefixo marcadorKEK.
// Com KEYHYBRID_REQUIRE_KEK=1 (serviço de sistema), a chave mestra só existe selada por KEK externa.
// O arquivo continua existindo para a regra da #41 (sem arquivo + data.db = recusa).
var (
	marcadorChaveiro = []byte("keyhybrid:secret-service:v1\n")
	marcadorKEK      = []byte("keyhybrid:kek:v1:")
)

const servicoChaveiro = "KeyHybrid"

// Remédio citado quando KEYHYBRID_REQUIRE_KEK=1 e não há KEK
const remedioKEK = "configure LoadCredentialEncrypted=master.key:/etc/credstore.encrypted/keyhybrid-master.key na unit ou KEYHYBRID_KEK_FD"

// Ponto de troca dos testes: o TestMain põe um chaveiro em memória e nenhum teste fala com o real
var (
	chaveiroGet       = keyring.Get
	chaveiroSet       = keyring.Set
	chaveiroExiste    = secretServiceRegistrado
	esperaChaveiro    = 60 * time.Second
	intervaloChaveiro = 2 * time.Second
)

// Um item por pasta da chave: um KEYHYBRID_HOME de teste nunca pisa no item do cofre real
func usuarioChaveiro(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return "master-key:" + dir
}

func parseKEKBytes(raw []byte) ([]byte, error) {
	if len(raw) == 32 {
		return bytes.Clone(raw), nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 32 {
		return bytes.Clone(trimmed), nil
	}
	if len(trimmed) == 64 {
		if decoded, err := hex.DecodeString(string(trimmed)); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(string(trimmed)); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, errors.New("KEK externa inválida (esperava 32 bytes crus, 64 hex ou base64 de 32 bytes)")
}

func lerKEKDeFD(rawFD string) ([]byte, error) {
	fd, err := strconv.Atoi(strings.TrimSpace(rawFD))
	if err != nil || fd < 3 {
		return nil, fmt.Errorf("KEYHYBRID_KEK_FD inválido (%q): use descritor >= 3", rawFD)
	}
	dupFD, err := syscall.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf("falha ao duplicar KEYHYBRID_KEK_FD=%d: %w", fd, err)
	}
	f := os.NewFile(uintptr(dupFD), "keyhybrid-kek-fd")
	if f == nil {
		_ = syscall.Close(dupFD)
		return nil, errors.New("falha ao abrir KEYHYBRID_KEK_FD")
	}
	defer f.Close()
	_, _ = f.Seek(0, io.SeekStart) // arquivos regulares suportam re-leitura; pipes ignoram
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, fmt.Errorf("falha ao ler KEYHYBRID_KEK_FD: %w", err)
	}
	defer clear(raw)
	return parseKEKBytes(raw)
}

// Em Linux headless sem Secret Service: checa $CREDENTIALS_DIRECTORY/master.key (systemd-creds)
// e KEYHYBRID_KEK_FD antes de recorrer ao arquivo local 0600.
func lerKEKExterna() (kek []byte, fonte string, configurada bool, err error) {
	if credsDir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY")); credsDir != "" {
		credPath := filepath.Join(credsDir, "master.key")
		raw, rerr := os.ReadFile(credPath)
		if rerr == nil {
			defer clear(raw)
			k, perr := parseKEKBytes(raw)
			if perr != nil {
				return nil, "systemd-creds", true, fmt.Errorf("%s: %w", credPath, perr)
			}
			return k, "systemd-creds", true, nil
		}
		if !errors.Is(rerr, fs.ErrNotExist) {
			return nil, "systemd-creds", true, fmt.Errorf("falha ao ler %s: %w", credPath, rerr)
		}
	}
	if rawFD := strings.TrimSpace(os.Getenv("KEYHYBRID_KEK_FD")); rawFD != "" {
		k, ferr := lerKEKDeFD(rawFD)
		if ferr != nil {
			return nil, "KEYHYBRID_KEK_FD", true, ferr
		}
		return k, "KEYHYBRID_KEK_FD", true, nil
	}
	return nil, "", false, nil
}

func selarComKEK(kek, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nonce, nonce, key, []byte("keyhybrid:kek:v1"))
	out := make([]byte, 0, len(marcadorKEK)+base64.StdEncoding.EncodedLen(len(sealed)))
	out = append(out, marcadorKEK...)
	out = base64.StdEncoding.AppendEncode(out, sealed)
	return out, nil
}

func abrirComKEK(kek, wrapped []byte) ([]byte, error) {
	b64 := bytes.TrimSpace(bytes.TrimPrefix(wrapped, marcadorKEK))
	raw, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil {
		return nil, fmt.Errorf("envelope KEK inválido: %w", err)
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(raw) < gcm.NonceSize() {
		return nil, errors.New("envelope KEK malformado")
	}
	nonce := raw[:gcm.NonceSize()]
	ct := raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, []byte("keyhybrid:kek:v1"))
}

// KEYHYBRID_REQUIRE_KEK aceita 1/0 e as formas usuais; qualquer outro valor falha alto (não vira 0 em silêncio)
func lerExigeKEK() (bool, error) {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("KEYHYBRID_REQUIRE_KEK")))
	switch v {
	case "", "0", "false", "no", "off":
		return false, nil
	case "1", "true", "yes", "on":
		return true, nil
	}
	return false, fmt.Errorf("KEYHYBRID_REQUIRE_KEK=%q não reconhecido: use 1 para exigir a KEK ou deixe a variável vazia", os.Getenv("KEYHYBRID_REQUIRE_KEK"))
}

// Chave nova (ou a .master.key antiga): no chaveiro, ou selada por KEK headless
// ($CREDENTIALS_DIRECTORY/master.key / KEYHYBRID_KEK_FD), ou em claro como fallback com aviso.
// Com KEYHYBRID_REQUIRE_KEK=1 nunca consulta o chaveiro nem grava em claro: sem KEK, erro.
func selarChave(dir string, key []byte) ([]byte, error) {
	exigeKEK, err := lerExigeKEK()
	if err != nil {
		return nil, err
	}
	if exigeKEK || !chaveiroExiste() {
		kek, fonte, ok, err := lerKEKExterna()
		if err != nil {
			return nil, err
		}
		if ok {
			defer clear(kek)
			sealed, serr := selarComKEK(kek, key)
			if serr != nil {
				return nil, fmt.Errorf("falha ao selar chave mestra com KEK (%s): %w", fonte, serr)
			}
			log.Printf("[KeyHybrid] chave mestra selada via KEK headless (%s) em %s", fonte, filepath.Join(dir, ".master.key.wrapped"))
			return sealed, nil
		}
		if exigeKEK {
			return nil, errors.New("KEYHYBRID_REQUIRE_KEK=1 e nenhuma KEK disponível; " + remedioKEK + "; a chave mestra não vai para o chaveiro nem fica em claro")
		}
		log.Printf("[KeyHybrid] AVISO: sem Secret Service nesta sessão (sem D-Bus, ex. container): a chave mestra fica EM CLARO em %s", filepath.Join(dir, ".master.key.wrapped"))
		return bytes.Clone(key), nil
	}
	if err := tentarChaveiro("gravar a chave mestra", func() error { return gravarEConferir(dir, key) }); err != nil {
		return nil, fmt.Errorf("não foi possível gravar a chave mestra no chaveiro do sistema: %w", err)
	}
	return bytes.Clone(marcadorChaveiro), nil
}

// Marcador: lê do chaveiro, esperando ele destravar; nunca cria chave nova nem volta para arquivo.
// Envelope KEK: decifra usando $CREDENTIALS_DIRECTORY/master.key ou KEYHYBRID_KEK_FD.
// 32 bytes crus: arquivo legado, que é migrado para o chaveiro ou KEK externa quando disponível.
// Com KEYHYBRID_REQUIRE_KEK=1 o marcador do chaveiro é recusado e o claro só segue selado pela KEK.
func abrirChaveSelada(dir string, data []byte) ([]byte, error) {
	caminho := filepath.Join(dir, ".master.key.wrapped")
	exigeKEK, err := lerExigeKEK()
	if err != nil {
		return nil, err
	}
	switch {
	case bytes.Equal(data, marcadorChaveiro):
		if exigeKEK {
			return nil, errors.New("KEYHYBRID_REQUIRE_KEK=1, mas a chave mestra deste cofre está no chaveiro da sessão do usuário, que o serviço de sistema não usa; leve as chaves para o cofre do serviço pelo backup .khvault")
		}
		var k []byte
		err := tentarChaveiro("ler a chave mestra", func() error {
			var e error
			k, e = lerDoChaveiro(dir)
			return e
		})
		if err != nil {
			return nil, fmt.Errorf("a chave mestra está no chaveiro do sistema (Secret Service), mas não foi lida em %s: %w; destrave o chaveiro (entre na sessão do usuário) e suba de novo; se o chaveiro foi recriado, mova este arquivo e a pasta pb_data para outro lugar e restaure o backup .khvault pelo app", esperaChaveiro, err)
		}
		return k, nil
	case bytes.HasPrefix(data, marcadorKEK):
		kek, _, ok, err := lerKEKExterna()
		if err != nil {
			return nil, fmt.Errorf("falha ao ler KEK externa: %w", err)
		}
		if !ok {
			if exigeKEK {
				return nil, fmt.Errorf("KEYHYBRID_REQUIRE_KEK=1 e a chave mestra está selada por KEK, mas nenhuma KEK está disponível; %s", remedioKEK)
			}
			return nil, errors.New("a chave mestra está selada por KEK externa, mas nem $CREDENTIALS_DIRECTORY/master.key nem KEYHYBRID_KEK_FD estão disponíveis")
		}
		defer clear(kek)
		k, err := abrirComKEK(kek, data)
		if err != nil {
			return nil, fmt.Errorf("falha ao decifrar chave mestra com a KEK externa: %w", err)
		}
		return k, nil
	case len(data) == 32 && exigeKEK:
		// Em claro só segue depois de selada pela KEK e gravada; qualquer falha recusa e deixa o arquivo como está
		kek, fonte, ok, err := lerKEKExterna()
		if err != nil {
			return nil, fmt.Errorf("falha ao ler KEK externa: %w", err)
		}
		if !ok {
			return nil, fmt.Errorf("KEYHYBRID_REQUIRE_KEK=1 e a chave mestra está em claro em %s, sem KEK para selar; %s", caminho, remedioKEK)
		}
		defer clear(kek)
		sealed, err := selarComKEK(kek, data)
		if err == nil {
			err = gravarAtomico(caminho, sealed)
		}
		if err != nil {
			return nil, fmt.Errorf("KEYHYBRID_REQUIRE_KEK=1: a chave mestra em claro de %s não foi selada pela KEK (%s): %w", caminho, fonte, err)
		}
		log.Printf("[KeyHybrid] chave mestra migrada de texto claro para KEK headless (%s) em %s", fonte, caminho)
		return bytes.Clone(data), nil
	case len(data) == 32:
		k := bytes.Clone(data)
		if chaveiroExiste() {
			if err := migrarParaChaveiro(dir, caminho, k); err != nil {
				log.Printf("[KeyHybrid] AVISO: chave mestra ainda EM CLARO em %s: chaveiro indisponível (%v)", caminho, err)
			}
			return k, nil
		}
		kek, fonte, ok, err := lerKEKExterna()
		if err != nil {
			log.Printf("[KeyHybrid] AVISO: chave mestra ainda EM CLARO em %s: KEK externa inválida (%v)", caminho, err)
			return k, nil
		}
		if ok {
			defer clear(kek)
			if sealed, serr := selarComKEK(kek, k); serr == nil {
				if werr := gravarAtomico(caminho, sealed); werr == nil {
					log.Printf("[KeyHybrid] chave mestra migrada de texto claro para KEK headless (%s) em %s", fonte, caminho)
				}
			}
		}
		return k, nil
	default:
		return nil, fmt.Errorf("formato inválido (%d bytes): esperava o marcador do chaveiro, envelope KEK ou 32 bytes", len(data))
	}
}

// Só troca o arquivo pelo marcador depois de gravar, ler de volta e comparar; qualquer falha deixa o legado intacto
func migrarParaChaveiro(dir, caminho string, k []byte) error {
	if !chaveiroExiste() {
		return errors.New("sem Secret Service nesta sessão (sem D-Bus, ex. container)")
	}
	if err := tentarChaveiro("migrar a chave mestra", func() error { return gravarEConferir(dir, k) }); err != nil {
		return err
	}
	if err := gravarAtomico(caminho, marcadorChaveiro); err != nil {
		return fmt.Errorf("item gravado no chaveiro, mas o arquivo não foi trocado pelo marcador: %w", err)
	}
	log.Printf("[KeyHybrid] chave mestra migrada para o chaveiro do sistema; %s guarda só o marcador", caminho)
	return nil
}

func gravarEConferir(dir string, key []byte) error {
	// simplificação: a string base64 não dá para zerar (Go não deixa); some com o GC
	if err := chaveiroSet(servicoChaveiro, usuarioChaveiro(dir), base64.StdEncoding.EncodeToString(key)); err != nil {
		return err
	}
	lida, err := lerDoChaveiro(dir)
	if err != nil {
		return fmt.Errorf("leitura de volta: %w", err)
	}
	defer clear(lida)
	if subtle.ConstantTimeCompare(lida, key) != 1 {
		return errors.New("o chaveiro devolveu outra chave na leitura de volta")
	}
	return nil
}

func lerDoChaveiro(dir string) ([]byte, error) {
	v, err := chaveiroGet(servicoChaveiro, usuarioChaveiro(dir))
	if err != nil {
		return nil, err
	}
	k, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(k) != 32 {
		clear(k)
		return nil, errors.New("item do chaveiro com formato inválido")
	}
	return k, nil
}

// Repete f a cada intervaloChaveiro até dar certo ou vencer esperaChaveiro. Uma chamada presa
// (pedido de destravar aberto na tela) não abre outra: espera ela até o prazo.
func tentarChaveiro(oQue string, f func() error) error {
	limite := time.Now().Add(esperaChaveiro)
	for {
		feito := make(chan error, 1)
		go func() { feito <- f() }()
		var err error
		select {
		case err = <-feito:
		case <-time.After(time.Until(limite)):
			return fmt.Errorf("o chaveiro não respondeu em %s (%s)", esperaChaveiro, oQue)
		}
		if err == nil {
			return nil
		}
		if time.Until(limite) < intervaloChaveiro {
			return err
		}
		log.Printf("[KeyHybrid] aguardando o chaveiro do sistema para %s: %v; nova tentativa em %s", oQue, err, intervaloChaveiro)
		time.Sleep(intervaloChaveiro)
	}
}

// Temporário 0600 + fsync + rename: o arquivo nunca fica pela metade
func gravarAtomico(caminho string, conteudo []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(caminho), ".master.key.wrapped.tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // depois do rename não há o que remover
	if _, err := tmp.Write(conteudo); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), caminho); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(caminho)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// "Inexistente" (sem sessão D-Bus ou ninguém atende org.freedesktop.secrets) é diferente de
// "trancado/erro": o primeiro é o modo container; o segundo espera e falha.
// Fora do Linux (macOS) segue o modo arquivo de antes.
func secretServiceRegistrado() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	conn, err := dbus.SessionBusPrivateNoAutoStartup()
	if err != nil {
		return false
	}
	defer conn.Close()
	if conn.Auth(nil) != nil || conn.Hello() != nil {
		return false
	}
	var temDono bool
	if conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, "org.freedesktop.secrets").Store(&temDono) == nil && temDono {
		return true
	}
	var ativaveis []string
	return conn.BusObject().Call("org.freedesktop.DBus.ListActivatableNames", 0).Store(&ativaveis) == nil &&
		slices.Contains(ativaveis, "org.freedesktop.secrets")
}
