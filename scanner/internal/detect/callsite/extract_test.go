package callsite

import "testing"

func TestSplitCallKeepsLiteral(t *testing.T) {
	src := "rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=2048,\n)\n"
	f := Parse(src, LangPython)
	if len(f.Calls) != 1 {
		t.Fatalf("calls=%d %#v", len(f.Calls), f.Calls)
	}
	c := f.Calls[0]
	if c.Callee != "rsa.generate_private_key" {
		t.Fatalf("callee=%s", c.Callee)
	}
	if c.StartLine != 1 || c.EndLine != 4 {
		t.Fatalf("lines %d-%d", c.StartLine, c.EndLine)
	}
	arg, ok := c.ArgLiteral("key_size", 1)
	if !ok || arg.Literal != "2048" {
		t.Fatalf("key_size=%#v ok=%v", arg, ok)
	}
}

func TestCommentAndStringAreNotCalls(t *testing.T) {
	src := "# rsa.generate_private_key(key_size=2048)\nprint(\"Cipher.getInstance(\\\"RSA\\\")\")\n"
	f := Parse(src, LangPython)
	for _, c := range f.Calls {
		if c.Callee == "rsa.generate_private_key" || c.Callee == "Cipher.getInstance" {
			t.Fatalf("matched non-call %s", c.Callee)
		}
	}
}

func TestJavaSplitGetInstance(t *testing.T) {
	src := "Cipher cipher = Cipher.getInstance(\n    \"AES/GCM/NoPadding\"\n);\n"
	f := Parse(src, LangJava)
	found := false
	for _, c := range f.Calls {
		if c.Callee == "Cipher.getInstance" {
			found = true
			arg, ok := c.ArgLiteral("", 0)
			if !ok || arg.Literal != "AES/GCM/NoPadding" {
				t.Fatalf("arg=%#v", arg)
			}
		}
	}
	if !found {
		t.Fatalf("missing call %#v", f.Calls)
	}
}

func TestReadAlgorithmTransformation(t *testing.T) {
	r := ReadAlgorithm("AES/GCM/NoPadding")
	if r.Name != "AES-GCM" {
		t.Fatalf("%+v", r)
	}
	r = ReadAlgorithm("sha256")
	if r.Name != "SHA-256" {
		t.Fatalf("%+v", r)
	}
	if ReadCurve("ECCurve.NamedCurves.nistP256") != "P-256" {
		t.Fatal("curve")
	}
}
