"""Multi-language prefilter: language-scoped keywords, test/vendor detection.

The Java table is benchmark-backed and must stay byte-identical; the Go, Python
and JavaScript/TypeScript tables are hunt-only and purely additive. The key
invariant tested here is isolation: a file is only ever matched against its own
language's keywords, so adding another language can never shift which Java files
the prefilter keeps (and so can never move a frozen CWE-Bench-Java number).
"""
from auditor.prefilter import (KEYWORDS, drop_reason, is_non_product, is_test,
                               keep, lang_for)

SUPPORTED = ("java", "go", "python", "javascript")
CLASSES = ("path", "cmdi", "xss", "codei", "sqli")


def test_lang_for_maps_extensions():
    assert lang_for("a/b/Foo.java") == "java"
    assert lang_for("x/server.go") == "go"
    assert lang_for("pkg/mod.py") == "python"
    assert lang_for("pkg/mod.pyw") == "python"
    assert lang_for("src/app.js") == "javascript"
    assert lang_for("src/app.jsx") == "javascript"
    assert lang_for("src/app.mjs") == "javascript"
    assert lang_for("src/app.ts") == "javascript"
    assert lang_for("src/app.tsx") == "javascript"
    assert lang_for("README.md") == ""      # unknown extension -> no table
    assert lang_for("Makefile") == ""        # no extension at all


def test_keep_defaults_to_java_for_legacy_callers():
    # no lang argument means Java, so every pre-existing call site and test is
    # unchanged. This is what guarantees the frozen Java numbers don't move.
    assert keep("new ProcessBuilder(cmd)", ["cmdi"]) is True
    assert keep("int x = 1;", ["cmdi"]) is False


def test_unknown_language_is_never_prefiltered():
    # a language with no keyword table keeps everything (screen it, don't drop),
    # so pointing --exts at an unsupported language just disables the prefilter
    # for those files rather than dropping them all
    assert keep("nothing relevant here", ["cmdi"], lang="ruby") is True
    assert keep("x = 1", ["path", "cmdi"], lang_for("foo.rb")) is True


def test_all_or_unknown_class_keeps_everything_per_language():
    for lang in SUPPORTED:
        assert keep("whatever", ["all"], lang=lang) is True


def test_java_tokens_are_not_leaked_into_other_tables():
    # the benchmark-backed Java tokens stay present...
    assert "ProcessBuilder" in KEYWORDS["java"]["cmdi"]
    assert "Runtime.getRuntime" in KEYWORDS["java"]["cmdi"]
    assert "ObjectInputStream" in KEYWORDS["java"]["codei"]
    assert "java.io.File" in KEYWORDS["java"]["path"]
    # ...and have NOT bled into any other language's table, so a Java-only token
    # can never keep a non-Java file
    for lang in ("go", "python", "javascript"):
        assert "ProcessBuilder" not in KEYWORDS[lang]["cmdi"]
        assert "Runtime.getRuntime" not in KEYWORDS[lang]["cmdi"]
        assert "ObjectInputStream" not in KEYWORDS[lang]["codei"]
        assert "java.io.File" not in KEYWORDS[lang]["path"]


def test_every_supported_language_covers_every_bug_class():
    # the fill gate: no empty lists once the per-language research lands
    for lang in SUPPORTED:
        for c in CLASSES:
            assert KEYWORDS[lang].get(c), f"{lang}/{c} has no keywords"


def test_canonical_sinks_are_present_and_language_scoped():
    # a canonical sink for each new language keeps its own file but not a file of
    # another language (isolation, exercised through keep())
    assert keep("out := exec.Command(name)", ["cmdi"], lang="go") is True
    assert keep("out := exec.Command(name)", ["cmdi"], lang="python") is False
    assert keep("subprocess.run(cmd, shell=True)", ["cmdi"], lang="python") is True
    assert keep("subprocess.run(cmd, shell=True)", ["cmdi"], lang="go") is False
    assert keep("const cp = require('child_process')", ["cmdi"], lang="javascript") is True
    assert keep("const cp = require('child_process')", ["cmdi"], lang="go") is False


def test_is_test_covers_each_language():
    # java (unchanged behaviour)
    assert is_test("src/test/java/FooTest.java")
    assert is_test("a/b/FooTest.java")
    assert is_test("a/b/FooTests.java")
    # go
    assert is_test("pkg/handler_test.go")
    # python
    assert is_test("pkg/test_handler.py")
    assert is_test("pkg/handler_test.py")
    assert is_test("conftest.py")
    assert is_test("a/b/conftest.py")
    # js / ts
    assert is_test("src/app.test.ts")
    assert is_test("src/app.spec.js")
    assert is_test("src/app.test.tsx")
    assert is_test("src/__tests__/app.tsx")
    # product files are not tests
    assert not is_test("src/main/java/Foo.java")
    assert not is_test("pkg/handler.go")
    assert not is_test("pkg/handler.py")
    assert not is_test("src/app.ts")


def test_is_non_product_covers_vendored_dependency_dirs():
    assert is_non_product("node_modules/foo/index.js")
    assert is_non_product("vendor/github.com/x/y.go")
    assert is_non_product("app/__pycache__/x.pyc")
    assert is_non_product(".venv/lib/python3/site.py")
    assert is_non_product("project/site-packages/pkg/m.py")
    assert is_non_product("docs/guide.md")          # unchanged
    assert is_non_product("samples/demo.py")         # unchanged
    # product files are not vendored
    assert not is_non_product("src/main/java/Foo.java")
    assert not is_non_product("pkg/handler.go")
    assert not is_non_product("src/app.ts")


def test_drop_reason_is_language_scoped():
    # java unchanged
    assert drop_reason("src/main/java/A.java", "Runtime.getRuntime()", ["cmdi"]) is None
    assert drop_reason("src/main/java/A.java", "int x=1;", ["cmdi"]) == "no keyword for cmdi"
    # a .go file is "not a .java file" under the dev-tool default exts...
    assert drop_reason("pkg/a.go", "exec.Command(x)", ["cmdi"]).startswith("not a")
    # ...but kept under its own exts, matched against the Go table
    assert drop_reason("pkg/a.go", "exec.Command(x)", ["cmdi"], exts=(".go",)) is None
    assert drop_reason("pkg/a.go", "x := 1", ["cmdi"], exts=(".go",)) == "no keyword for cmdi"
