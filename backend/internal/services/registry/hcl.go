// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package registry

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// maxNesting is how deeply the source of a module may nest. The HCL parser recurses, and Go ends the
// process when a stack grows too large.
const maxNesting = 500

var errNesting = fmt.Errorf("the source nests more than %d levels deep", maxNesting)

// parseFile parses one HCL file and also returns its source.
func parseFile(path string) (*hclsyntax.Body, []byte, error) {
	source, err := os.ReadFile(path) //nolint:gosec // path is validated (from module directory)
	if err != nil {
		return nil, nil, err
	}
	if nestsTooDeep(source) {
		return nil, nil, errNesting
	}
	file, diags := hclsyntax.ParseConfig(source, path, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, nil, fmt.Errorf("parse error: %s", diags.Error())
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, nil, errors.New("unexpected body type")
	}
	return body, source, nil
}

var closers = map[hclsyntax.TokenType]hclsyntax.TokenType{
	hclsyntax.TokenOBrace:          hclsyntax.TokenCBrace,
	hclsyntax.TokenOBrack:          hclsyntax.TokenCBrack,
	hclsyntax.TokenOParen:          hclsyntax.TokenCParen,
	hclsyntax.TokenOQuote:          hclsyntax.TokenCQuote,
	hclsyntax.TokenOHeredoc:        hclsyntax.TokenCHeredoc,
	hclsyntax.TokenTemplateInterp:  hclsyntax.TokenTemplateSeqEnd,
	hclsyntax.TokenTemplateControl: hclsyntax.TokenTemplateSeqEnd,
}

// nestsTooDeep reports whether parsing source could recurse past maxNesting. It counts the open
// brackets, quotes and templates, and within each the open directives and the operators and indexes
// of the expression being read, which nest without a bracket of their own. Where source is not valid it may
// count more than the parser nests, never less.
func nestsTooDeep(source []byte) bool {
	tokens, _ := hclsyntax.LexConfig(source, "", hcl.InitialPos)
	type level struct {
		close hclsyntax.TokenType
		lines bool // a newline ends an expression
		empty bool
		links int
	}
	levels := []level{{lines: true}}
	depth := 0
	for _, token := range tokens {
		top := &levels[len(levels)-1]
		newline := bytes.HasSuffix(token.Bytes, []byte("\n")) // a token of its own, or the end of a comment
		if top.empty && !newline && token.Type != hclsyntax.TokenComment {
			top.empty = false
			word := string(token.Bytes)
			top.lines = top.lines && word != "for"
			if top.close == hclsyntax.TokenTemplateSeqEnd {
				// What a directive opens or closes is in the template around it.
				template := &levels[len(levels)-2]
				switch {
				case word == "if" || word == "for":
					template.links++
					depth++
				case (word == "endif" || word == "endfor") && template.links > 0:
					template.links--
					depth--
				}
			}
		}
		switch token.Type { //nolint:exhaustive // the other tokens do not nest
		case hclsyntax.TokenOBrack:
			top.links++ // it can be one of a chain: a[0][1]
			levels = append(levels, level{close: closers[token.Type]})
			depth += 2
		case hclsyntax.TokenTemplateControl:
			levels = append(levels, level{close: closers[token.Type], empty: true})
			depth++
		case hclsyntax.TokenOBrace, hclsyntax.TokenOParen, hclsyntax.TokenOQuote, hclsyntax.TokenOHeredoc, hclsyntax.TokenTemplateInterp:
			braces := token.Type == hclsyntax.TokenOBrace
			levels = append(levels, level{close: closers[token.Type], lines: braces, empty: braces})
			depth++
		case top.close:
			depth -= 1 + top.links
			levels = levels[:len(levels)-1]
		case hclsyntax.TokenComma, hclsyntax.TokenNewline, hclsyntax.TokenComment:
			if token.Type == hclsyntax.TokenComma || (newline && top.lines) {
				depth -= top.links
				top.links = 0
			}
		case hclsyntax.TokenStar, hclsyntax.TokenSlash, hclsyntax.TokenPlus, hclsyntax.TokenMinus, hclsyntax.TokenPercent,
			hclsyntax.TokenEqualOp, hclsyntax.TokenNotEqual, hclsyntax.TokenLessThan, hclsyntax.TokenLessThanEq,
			hclsyntax.TokenGreaterThan, hclsyntax.TokenGreaterThanEq, hclsyntax.TokenAnd, hclsyntax.TokenOr,
			hclsyntax.TokenBang, hclsyntax.TokenQuestion, hclsyntax.TokenColon:
			top.links++
			depth++
		}
		if depth > maxNesting {
			return true
		}
	}
	return false
}

// constant evaluates an expression whose value is no larger than its source: literals, and lists,
// objects and arithmetic of them. Others, such as a for expression or a number written into a
// string, can describe a value of any size in a few bytes, so they are not evaluated.
func constant(expr hclsyntax.Expression) (cty.Value, bool) {
	if !isConstant(expr) {
		return cty.NilVal, false
	}
	value, diags := expr.Value(nil)
	return value, !diags.HasErrors()
}

func isConstant(expr hclsyntax.Expression) bool {
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return true
	case *hclsyntax.ParenthesesExpr:
		return isConstant(e.Expression)
	case *hclsyntax.UnaryOpExpr:
		return isConstant(e.Val)
	case *hclsyntax.BinaryOpExpr:
		// A remainder is computed on whole numbers, which can be far larger than they are written.
		return e.Op != hclsyntax.OpModulo && isConstant(e.LHS) && isConstant(e.RHS)
	case *hclsyntax.TemplateExpr:
		for _, part := range e.Parts {
			if literal, ok := part.(*hclsyntax.LiteralValueExpr); !ok || literal.Val.Type() != cty.String {
				return false
			}
		}
		return true
	case *hclsyntax.TupleConsExpr:
		for _, item := range e.Exprs {
			if !isConstant(item) {
				return false
			}
		}
		return true
	case *hclsyntax.ObjectConsExpr:
		for _, item := range e.Items {
			if _, ok := constantKey(item.KeyExpr); !ok || !isConstant(item.ValueExpr) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// constantKey returns the name an object's key has, when it is a word, a string or a small number. A
// key becomes a string, and a number can be far longer as one than it is in the source.
func constantKey(expr hclsyntax.Expression) (string, bool) {
	if key, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		if word := hcl.ExprAsKeyword(key); word != "" && !key.ForceNonLiteral {
			return word, true
		}
		expr = key.Wrapped
	}
	switch e := expr.(type) {
	case *hclsyntax.TemplateExpr:
		return constantString(e)
	case *hclsyntax.LiteralValueExpr:
		if e.Val.IsNull() || e.Val.Type() != cty.Number {
			return "", false
		}
		number := e.Val.AsBigFloat()
		if exponent := number.MantExp(nil); exponent < -64 || exponent > 64 {
			return "", false
		}
		return number.Text('f', -1), true
	default:
		return "", false
	}
}

// constantString returns the value of a string without interpolation.
func constantString(expr hclsyntax.Expression) (string, bool) {
	value, ok := constant(expr)
	if !ok || value.IsNull() || value.Type() != cty.String {
		return "", false
	}
	return value.AsString(), true
}

// objectItems returns the expressions of an object by key. The last one wins, as it does in HCL.
func objectItems(expr hclsyntax.Expression) (map[string]hclsyntax.Expression, bool) {
	object, ok := expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return nil, false
	}
	items := make(map[string]hclsyntax.Expression, len(object.Items))
	for _, item := range object.Items {
		if key, ok := constantKey(item.KeyExpr); ok {
			items[key] = item.ValueExpr
		}
	}
	return items, true
}

// sourceOf returns an expression as it is written.
func sourceOf(expr hclsyntax.Expression, source []byte) string {
	return string(expr.Range().SliceBytes(source))
}
