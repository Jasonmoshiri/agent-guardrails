"""The shell readers: what each command line really runs."""
import unittest

from agent_guardrails import bash, cmdshell, powershell
from agent_guardrails.paths import PathContext

POSIX = PathContext(cwd="/home/ana/proj", home="/home/ana", project="/home/ana/proj")
WIN = PathContext(cwd="C:\\Users\\ana\\proj", home="C:\\Users\\ana", project="C:\\Users\\ana\\proj")


def argvs(cmds):
    return [[w.text for w in c.argv] for c in cmds]


class Bash(unittest.TestCase):
    def run_(self, src):
        return bash.evaluate(src, POSIX)

    def test_quotes_and_escapes_join_into_one_word(self):
        for src in ("r''m -rf x", '"r"m -rf x', "\\rm -rf x", "$'\\x72\\x6d' -rf x", "'rm' -rf x"):
            with self.subTest(src):
                self.assertEqual(argvs(self.run_(src)), [["rm", "-rf", "x"]])

    def test_tilde_and_home(self):
        self.assertEqual(argvs(self.run_("rm ~ ~/a $HOME/b")), [["rm", "/home/ana", "/home/ana/a", "/home/ana/b"]])

    def test_variables_set_on_the_line_are_followed(self):
        self.assertEqual(argvs(self.run_("X=rm; D=~; $X -rf $D")), [["rm", "-rf", "/home/ana"]])

    def test_unknown_variables_are_dynamic(self):
        (cmd,) = self.run_("rm -rf $SOMEWHERE")
        self.assertTrue(cmd.argv[2].dynamic)

    def test_default_values(self):
        (cmd,) = self.run_("rm -rf ${NOPE:-/tmp/x}")
        self.assertEqual(cmd.argv[2].text, "/tmp/x")
        self.assertTrue(cmd.argv[2].dynamic)

    def test_plain_substitutions_are_folded(self):
        self.assertEqual(argvs(self.run_("rm -rf $(echo ~)"))[-1], ["rm", "-rf", "/home/ana"])
        self.assertEqual(argvs(self.run_("`printf rm` -rf x"))[-1], ["rm", "-rf", "x"])
        (_, cmd) = self.run_("rm -rf $(cat list.txt)")
        self.assertTrue(cmd.argv[2].dynamic)

    def test_substitution_commands_run_first(self):
        self.assertEqual(argvs(self.run_("echo $(rm -rf x)")), [["rm", "-rf", "x"], ["echo", ""]])

    def test_nested_parens_inside_substitution(self):
        cmds = self.run_("echo $(f() { echo hi; }; (rm -rf x))")
        self.assertIn(["rm", "-rf", "x"], argvs(cmds))

    def test_operators_split_commands(self):
        cmds = self.run_("a && b || c; d | e & f")
        self.assertEqual([c.argv[0].text for c in cmds], list("abcdef"))
        self.assertIs(cmds[4].pipe_in, cmds[3])

    def test_function_bodies_are_read(self):
        self.assertIn(["rm", "-rf", "/home/ana"], argvs(self.run_("f() { rm -rf ~; }; f")))

    def test_cd_moves_the_working_folder(self):
        cmds = self.run_("cd .. && ls; cd - ; pushd /tmp; popd")
        self.assertEqual(cmds[1].cwd, "/home/ana")
        self.assertEqual(cmds[3].cwd, "/home/ana/proj")

    def test_subshell_restores_state(self):
        cmds = self.run_("(cd /; ls); ls")
        self.assertEqual(cmds[-1].cwd, "/home/ana/proj")

    def test_brace_expansion(self):
        self.assertEqual(argvs(self.run_("rm -rf /x/{a,b}")), [["rm", "-rf", "/x/a", "/x/b"]])

    def test_for_loop_over_literal_values(self):
        cmds = self.run_("for d in ~ /tmp; do rm -rf $d; done")
        self.assertEqual(argvs(cmds), [["rm", "-rf", "/home/ana", "/tmp"]])

    def test_heredoc_body(self):
        (cmd,) = self.run_("bash <<EOF\nrm -rf ~\nEOF")
        self.assertEqual(cmd.redirects[0].heredoc.rstrip("\n"), "rm -rf ~")

    def test_comments_are_ignored(self):
        self.assertEqual(argvs(self.run_("ls # rm -rf ~")), [["ls"]])


class PowerShell(unittest.TestCase):
    def run_(self, src):
        return powershell.evaluate(src, WIN)

    def test_aliases_become_cmdlets(self):
        self.assertEqual(self.run_("rm -r x")[0].name, "remove-item")
        self.assertEqual(self.run_("gc .env")[0].name, "get-content")

    def test_set_alias_is_followed(self):
        cmds = self.run_("Set-Alias x Remove-Item; x C:\\a")
        self.assertEqual(cmds[-1].name, "remove-item")

    def test_typographic_dashes_and_quotes(self):
        (cmd,) = self.run_("Remove-Item \u2013Recurse \u201cC:\\Users\u201d")
        self.assertEqual([w.text for w in cmd.argv], ["remove-item", "-recurse", "C:\\Users"])

    def test_string_concatenation(self):
        cmd = [c for c in self.run_("Remove-Item ('C:\\Us' + 'ers') -Recurse") if c.name == "remove-item"][0]
        self.assertEqual(cmd.argv[1].text, "C:\\Users")

    def test_variables(self):
        cmds = self.run_("$p = 'C:\\x'; Remove-Item $p")
        self.assertEqual(cmds[-1].argv[1].text, "C:\\x")

    def test_static_calls_take_separate_arguments(self):
        cmds = self.run_("[IO.Directory]::Delete('C:\\x', $true)")
        self.assertEqual([w.text for w in cmds[0].argv], ["[io.directory]::delete", "C:\\x", "true"])

    def test_bare_values_are_printed_but_conditions_are_not(self):
        printed = [c for c in self.run_("$env:GITHUB_TOKEN") if c.name == "write-output"]
        self.assertEqual(len(printed), 1)
        tested = [c for c in self.run_("if ($env:GITHUB_TOKEN) { 'yes' }") if c.name == "write-output"]
        self.assertEqual([c.argv[1].text for c in tested], ["yes"])


class Cmd(unittest.TestCase):
    def test_variables_and_caret_escapes(self):
        cmds = cmdshell.evaluate("set T=C:\\x&& r^d /s /q %T%", WIN)
        self.assertEqual([w.text for w in cmds[-1].argv], ["rd", "/s", "/q", "C:\\x"])

    def test_glued_switches(self):
        (cmd,) = cmdshell.evaluate("del/s/q C:\\x\\*", WIN)
        self.assertEqual([w.text for w in cmd.argv][:3], ["del", "/s", "/q"])

    def test_unknown_variables_are_dynamic(self):
        (cmd,) = cmdshell.evaluate("rd /s /q %TARGET%", WIN)
        self.assertTrue(cmd.argv[-1].dynamic)


if __name__ == "__main__":
    unittest.main()
