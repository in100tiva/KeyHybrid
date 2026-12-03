package main

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Validade e escopo da chave NO PROVEDOR (#87): só informativos, o gateway não aplica nada.
// As regras que o gateway aplica são os scopes/expires_at dos tokens kh_st_ (tokens.go).
const (
	diasAvisoValidade   = 7
	diasChaveParada     = 30
	maxEscopoProvedor   = 200
	minSegredoComparado = 16 // simplificação: segredo mais curto não é comparado, senão a recusa vira teste de palpite de PIN ou senha curta pelo token local; comparar os curtos só se a rota ganhar um limite que torne a força bruta inviável
)

// validarMetaChave normaliza e valida os dois campos; a mensagem de erro nunca repete o valor recebido.
func validarMetaChave(expira, escopo, segredo string) (string, string, error) {
	expira, escopo = strings.TrimSpace(expira), strings.TrimSpace(escopo)
	if expira != "" {
		if _, err := time.Parse(time.DateOnly, expira); err != nil {
			return "", "", errors.New("validade inválida: use a data no formato AAAA-MM-DD")
		}
	}
	if utf8.RuneCountInString(escopo) > maxEscopoProvedor {
		return "", "", fmt.Errorf("escopo no provedor longo demais (máximo %d caracteres)", maxEscopoProvedor)
	}
	// barra controle (ESC/ANSI, TAB), formatação invisível (bidi U+202E, U+2066-2069, U+200B, U+FEFF) e invisíveis que o IsPrint aceita (seletores de variação, U+034F, preenchedores Hangul, U+2800)
	if !utf8.ValidString(escopo) || strings.IndexFunc(escopo, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || r == 0x2800
	}) >= 0 {
		return "", "", errors.New("escopo no provedor com caractere de controle ou invisível")
	}
	if utf8.RuneCountInString(segredo) >= minSegredoComparado && strings.Contains(escopo, segredo) {
		return "", "", errors.New("o escopo no provedor não pode conter a chave")
	}
	return expira, escopo, nil
}

// avisoDaChave usa o fuso de agora (keyView passa time.Now(), o fuso local do gateway).
func avisoDaChave(expiraEm string, diasSemUso *int, agora time.Time) string {
	var partes []string
	if expiraEm != "" {
		loc := agora.Location()
		hoje := time.Date(agora.Year(), agora.Month(), agora.Day(), 0, 0, 0, 0, loc)
		vence, err := time.ParseInLocation(time.DateOnly, expiraEm, loc)
		n := int(math.Round(vence.Sub(hoje).Hours() / 24))
		switch {
		case err != nil:
			partes = append(partes, "validade ilegível") // a data gravada não lê: o aviso nunca some calado
		case n < 0:
			partes = append(partes, "vencida há "+emDias(-n))
		case n == 0:
			partes = append(partes, "vence hoje")
		case n <= diasAvisoValidade:
			partes = append(partes, "vence em "+emDias(n))
		}
	}
	if diasSemUso != nil && *diasSemUso >= diasChaveParada {
		partes = append(partes, "sem uso há "+emDias(*diasSemUso)+": revogue no provedor se não precisar")
	}
	return strings.Join(partes, " · ")
}

func emDias(n int) string {
	if n == 1 {
		return "1 dia"
	}
	return fmt.Sprintf("%d dias", n)
}
