"""
Label-free file pre-filter for big repos.

Keeps a file only if it mentions an API relevant to the bug classes being hunted,
and drops test code. It never reads ground truth and is applied identically to
every config, so comparisons stay fair; its recall (did it keep the labelled
file?) is reported separately so its effect is visible.

Keywords are scoped by language (keyed on the file's extension). A .java file is
only ever matched against the Java list, a .go file against the Go list, and so
on. That keeps the Java behaviour (and the frozen CWE-Bench-Java prefilter
numbers) byte-identical while the other languages are purely additive. A file
whose extension has no keyword table is never dropped by the prefilter, so
pointing --exts at an unsupported language just screens every file (same as
--no-prefilter for those files).
"""
from __future__ import annotations
import re

# Per-language keyword tables. Each maps a bug class to substring tokens matched
# case-sensitively against raw file text. Java is the tuned, benchmark-backed
# list; the others are recall-first and unvalidated (hunt mode only).
KEYWORDS = {
    "java": {
        "path": ["java.io.File", "new File(", "Paths.get(", "Path.of(", "FileInputStream",
                 "FileOutputStream", "FileReader", "FileWriter", "ZipEntry", "ZipFile",
                 "getResource", ".resolve(", "Files."],
        "cmdi": ["Runtime.getRuntime", "ProcessBuilder", ".exec(", "Commandline", "CommandLine",
                 # Jenkins and commons-exec run processes without ProcessBuilder in sight
                 "ArgumentListBuilder", "ProcStarter", ".launch(", "DefaultExecutor"],
        "xss": ["HttpServletResponse", "getWriter(", "PrintWriter", "ResponseBody", "html",
                "Html", "escape", "Escape", "sanitize", "Sanitize", "Policy",
                "JspWriter", "sendRedirect(",
                # code that builds HTML by hand (wiki plugins, error pages)
                "href", "<a ", "<ul", "<div", "<span", "<td", "<table"],
        "codei": ["ScriptEngine", "ExpressionParser", "Expression", "Ognl", "OGNL",
                  "ELProcessor", "ValueStack", "Class.forName", "defineClass", "MVEL",
                  "Velocity", "freemarker", "Freemarker", "groovy", "Groovy", "eval(",
                  # CWE-94 in CWE-Bench-Java also covers deserialization and JNDI RCE
                  # .readObject() is a deserialization call; readObject( alone matches
                  # every custom Serializable hook
                  "Yaml", "ObjectInputStream", ".readObject()", "fromXML",
                  "InitialContext", "Nashorn"],
        # added for hunt.py; no CWE-Bench-Java run used sqli, so no tuned number moves
        "sqli": ["executeQuery", "executeUpdate", "prepareStatement", "createStatement",
                 "createQuery", "createNativeQuery", "createSQLQuery", "JdbcTemplate",
                 "jdbcTemplate", "Statement", "SELECT ", "select ", "ORDER BY", "order by",
                 "WHERE ", "where "],
    },
    # Go, Python and JavaScript/TypeScript are hunt-only (no benchmark backing yet),
    # recall-first, from per-language sink-API research. Their recall is unmeasured;
    # report prefilter recall separately before trusting any cross-language number.
    "go": {
        # path: file/dir ops, path join/clean, fs serving, archive extraction, uploads
        "path": [
            "os.Open", "os.Read", "os.Create", "os.Remove", "os.Mkdir",
            "os.Rename(", "os.Stat(", "os.Symlink(", "os.DirFS(",
            "ioutil.ReadFile(", "ioutil.WriteFile(", "io/ioutil",
            "path/filepath", "filepath.Join(", "filepath.Clean(", "filepath.Abs(",
            "filepath.Rel(", "filepath.EvalSymlinks(", "filepath.Walk",
            "path.Join(", "path.Clean(",
            "io/fs", "http.FS(", "http.ServeFile", "http.FileServer", "http.Dir(",
            "http.ServeContent(",
            "archive/zip", "zip.NewReader(", "zip.OpenReader(", "archive/tar", "tar.NewReader(",
            ".FormFile(", "Filename", ".SaveUploadedFile(", ".SendFile(", ".Static(", ".Attachment(",
            "afero", "securejoin",
        ],
        # cmdi: process execution; idiomatic Go passes the shell flag as its own arg
        "cmdi": [
            "os/exec", "exec.Command(", "exec.CommandContext(", ".CombinedOutput(",
            "os.StartProcess(", "syscall.Exec(", "syscall.ForkExec(", "syscall.StartProcess(",
            "unix.Exec(",
            "/bin/sh", "/bin/bash", "\"sh\"", "\"bash\"", "\"-c\"", "\"cmd\"", "cmd.exe",
            "\"/c\"", "\"/C\"", "powershell", "mvdan.cc/sh",
        ],
        # codei: template SSTI, plugin loading, deserialization, embedded interpreters
        "codei": [
            "text/template", "html/template", "template.New(", ".Execute(",
            ".ExecuteTemplate(", ".Funcs(",
            "template.HTML(", "template.JS(", "template.URL(",
            "plugin.Open(",
            "encoding/gob", "gob.NewDecoder(", "yaml.Unmarshal(", "yaml.NewDecoder(",
            "gopkg.in/yaml", "xml.Unmarshal(",
            "goja", "RunString(", "RunScript(", "robertkrimen/otto", "yaegi",
            "gopher-lua", "DoString(", "starlark", "tengo",
            "govaluate", "gval", "expr-lang/expr", "antonmedv/expr", "cel-go", "pongo2",
            "Eval(", "MethodByName(",
        ],
        # xss: response output, escaping-bypass typed strings, redirects, hand-built HTML
        "xss": [
            "http.ResponseWriter", "text/template",
            "template.HTML(", "template.JS(", "template.URL(", "template.CSS(",
            "template.HTMLAttr(", "template.Srcset(", "template.JSStr(",
            "http.Redirect(", ".HTML(", ".Redirect(", ".Render(",
            "gin.Context", "echo.Context", "fiber.Ctx",
            "io.WriteString(", "Fprintf(w",
            "html", "HTML", "escape", "Escape", "sanitize", "Sanitize", "Policy", "href",
            "bluemonday", "goldmark", "blackfriday",
            "<a ", "<div", "<span", "<script", "innerHTML",
        ],
        # sqli: query exec + raw-SQL construction; SQL literals anchored to cut comment noise
        "sqli": [
            "database/sql",
            ".Query(", ".QueryRow(", ".Exec(", ".QueryContext(", ".ExecContext(",
            ".QueryRowContext(", ".Prepare(",
            "sqlx.", ".Queryx(", ".NamedExec(", ".MustExec(",
            "gorm", ".Raw(", ".Where(", ".Order(", ".Group(", ".Having(", ".Joins(",
            "pgx", "squirrel", "goqu", "xorm", "uptrace/bun",
            "SELECT ", "select ", "INSERT INTO", "DELETE FROM", "WHERE ", "where ",
            "ORDER BY", "order by",
        ],
    },
    "python": {
        # path: open(, path building, file IO, archive extraction, static serving/uploads
        "path": ["open(", "os.path", "pathlib", "Path(", ".joinpath(", ".resolve(",
                 "os.listdir(", "os.scandir(", "os.walk(", "os.remove(", "os.unlink(",
                 "os.rename(", "os.mkdir(", "os.makedirs(", "shutil", "zipfile",
                 "ZipFile(", "tarfile", ".extractall(", ".extract(", ".namelist(",
                 "send_file(", "send_from_directory(", "safe_join(", "secure_filename(",
                 "FileResponse(", "StaticFiles(", "FileSystemStorage", "aiofiles", "UploadFile"],
        # cmdi: process execution; shell=True is the strongest single signal
        "cmdi": ["subprocess", "Popen(", "os.system(", "os.popen(", "os.spawn", "os.exec",
                 "os.posix_spawn", "shell=True", "check_output(", "check_call(",
                 "getoutput(", "getstatusoutput(", "create_subprocess_exec",
                 "create_subprocess_shell", "pty.spawn("],
        # codei: dynamic code/eval, dangerous deserialization, SSTI (yaml.load is the unsafe one)
        "codei": ["eval(", "exec(", "__import__(", "import_module(", "pickle", "marshal",
                  "Unpickler", "yaml.load", "yaml.unsafe_load", "yaml.full_load",
                  "FullLoader", "UnsafeLoader", "Loader=",
                  "render_template_string(", "from_string(", "Template(", "Environment(",
                  "jinja2", "Jinja2", "mako", "Mako"],
        # xss: HTML/response emission, (un)escaping, redirects, unsafe-marking
        "xss": ["render_template(", "render_template_string(", "mark_safe", "format_html",
                "Markup", "SafeString", "safestring", "|safe", "| safe", "autoescape",
                "Response(", "make_response(", "redirect(", "text/html",
                "escape(", "unescape(", "bleach", "nh3",
                "<script", "<div", "<a ", "<span", "<img"],
        # sqli: query execution + raw-SQL; SQL keywords uppercase only (lowercase hits prose)
        "sqli": [".execute(", ".executemany(", "executescript(", ".cursor(",
                 ".raw(", ".extra(", "RawSQL(", "from_statement(", "exec_driver_sql",
                 "sqlite3", "psycopg", "pymysql", "MySQLdb", "cx_Oracle", "asyncpg", "read_sql",
                 "SELECT ", "INSERT INTO", "UPDATE ", "DELETE FROM", "WHERE ", "ORDER BY"],
    },
    # one list serves both JavaScript and TypeScript
    "javascript": {
        # path: fs/path ops, static serving, archive extraction, uploads
        "path": ["'fs", "\"fs", "node:fs", "'path'", "\"path\"", "node:path",
                 "readFile", "writeFile", "createReadStream", "createWriteStream",
                 "readdir", "realpath", "path.join(", "path.resolve(", "path.normalize(",
                 ".sendFile(", ".download(", ".static(", "serve-static", "koa-static",
                 "koa-send", "unzipper", "AdmZip", "adm-zip", "extractAllTo",
                 "extractEntryTo", "tar.x(", "tar.extract(", "'tar'", "\"tar\"",
                 "extract-zip", "yauzl", "decompress", "StreamableFile"],
        # cmdi: child_process + shell wrappers (bare .exec( dropped: regex .exec collision)
        "cmdi": ["child_process", "execSync", "execFile", "spawn", "shelljs",
                 "shell.exec(", "execa"],
        # codei: eval, vm, SSTI template engines, dangerous deserialization
        "codei": ["eval(", " Function(", "runInNewContext", "runInThisContext",
                  "runInContext", "vm.Script", "'vm'", "\"vm\"", "node:vm", "vm2",
                  "handlebars", "Handlebars", "'ejs'", "\"ejs\"", "'pug'", "\"pug\"",
                  "nunjucks", ".render(", "@Render(", "view engine", ".compile(",
                  ".template(", ".renderString(", "node-serialize", "unserialize(",
                  "serialize-to-js", "funcster", "js-yaml", "yaml.load("],
        # xss: DOM sinks, response emit, (un)escaping, redirects (no bare 'html': too broad in JS)
        "xss": ["innerHTML", "outerHTML", "insertAdjacentHTML", "dangerouslySetInnerHTML",
                "document.write", "v-html", "bypassSecurityTrust", "res.send(",
                "reply.send(", "response.send(", "ctx.body", "redirect(", "Redirect(",
                "href", "text/html", ".html(", "renderToString", "SafeString",
                "DOMPurify", "sanitize", "Sanitize", "escapeHtml", "escapeHTML",
                "escape-html", "unescape(", "xss", "'<", "\"<", "`<"],
        # sqli: query build/exec; $queryRaw/$executeRaw also catch the Unsafe variants
        "sqli": [".query(", ".execute(", "$queryRaw", "$executeRaw", ".raw(", "Raw(",
                 "createQueryBuilder", "sequelize", "Sequelize", "typeorm", "knex",
                 "mysql", "sqlite", "'pg", "\"pg", ".prepare(",
                 "SELECT ", "select ", "WHERE ", "where ", "ORDER BY", "order by",
                 "INSERT INTO", "insert into"],
    },
}

# Tuned on the 40-CVE CWE-Bench-Java workspace with prefilter_check.py --keywords.
# Dropped there because they kept many files (XStream 623, getParameter( 295,
# parseObject 103, <li 49, Hessian 37) and were never the only keyword keeping
# a CVE's bug file. XStream matches the library's own package name.

# File extension -> language table above. Extensions not listed get no prefilter
# (every such file is kept). .ts/.tsx share the JavaScript list.
LANG_BY_EXT = {
    ".java": "java",
    ".go": "go",
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".tsx": "javascript",
}


def lang_for(path: str) -> str:
    """Language key for a path, by extension. Unknown extensions return "" (no
    keyword table -> the prefilter keeps the file)."""
    i = path.rfind(".")
    ext = path[i:].lower() if i >= 0 else ""
    return LANG_BY_EXT.get(ext, "")


# Test-code paths. The shared directory names (src/test, test, tests, ...) and the
# Java suffix are unchanged; the rest are language-specific suffixes/dirs that
# cannot match a Java path, so Java classification stays byte-identical.
TEST_PATH = re.compile(
    r"(^|/)(src/test|test|tests|testing|it|__tests__)/"
    r"|Test[s]?\.java$"
    r"|_test\.(go|py)$|(^|/)test_[^/]*\.py$|(^|/)conftest\.py$"
    r"|\.(test|spec)\.(js|jsx|mjs|cjs|ts|tsx)$"
)


# demo apps, samples and docs ship in the repo but aren't the library the CVE is
# in; auditing them costs money and only adds off-target findings. The vendored
# dependency dirs (node_modules, vendor, site-packages, ...) and generated-code
# suffixes (*.pb.go, *_pb2.py, *.min.js, ...) never hold a product .java file, so
# adding them does not change Java classification.
NON_PRODUCT = re.compile(
    r"(^|/)(docs?|samples?|examples?|showcase|demos?|apps/showcase"
    r"|node_modules|vendor|__pycache__|site-packages|\.venv|venv|bower_components)/"
    r"|\.min\.js$|\.pb\.go$|_gen\.go$|\.gen\.go$|_pb2\.py$|\.d\.ts$")


def is_test(path: str) -> bool:
    return bool(TEST_PATH.search(path))


def is_non_product(path: str) -> bool:
    return bool(NON_PRODUCT.search(path)) or "-sample" in path or "-example" in path


def keep(text: str, classes: list[str], lang: str = "java") -> bool:
    """True if the file text mentions any keyword for any of the classes, using
    the keyword table for `lang` (default Java, so legacy callers are unchanged).
    Unknown/'all' classes, or a language with no table, keep everything."""
    table = KEYWORDS.get(lang, {})
    words = [w for c in classes for w in table.get(c, [])]
    if not words or any(c not in table for c in classes):
        return True
    return any(w in text for w in words)


def drop_reason(inner: str, text: str, classes: list[str],
                exts: tuple[str, ...] = (".java",)) -> str | None:
    """Why build_project_units would skip this file (path relative to its
    project), or None if it is kept. Same order of checks as the unit builder."""
    if not inner.endswith(exts):
        return f"not a {'/'.join(exts)} file"
    if is_test(inner):
        return "test path"
    if is_non_product(inner):
        return "docs/sample/example path"
    if not keep(text, classes, lang_for(inner)):
        return "no keyword for " + "/".join(classes)
    return None
