// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build scripts

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// releaseWorkflow returns .github/workflows/release.yml.
func releaseWorkflow(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// block returns the lines after the one that is header, as long as they are
// indented deeper than it or empty.
func block(t *testing.T, text, header string) string {
	t.Helper()
	_, rest, ok := strings.Cut("\n"+text, "\n"+header+"\n")
	if !ok {
		t.Fatalf("no line %q", header)
	}
	indent := len(header) - len(strings.TrimLeft(header, " "))
	var out []string
	for _, line := range strings.Split(rest, "\n") {
		if body := strings.TrimLeft(line, " "); body != "" && len(line)-len(body) <= indent {
			break
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// job returns the lines of one job without the comments.
func job(t *testing.T, name string) string {
	t.Helper()
	comment := regexp.MustCompile(`(?m)^\s*#.*\n`)
	return comment.ReplaceAllString(block(t, block(t, releaseWorkflow(t), "jobs:"), "  "+name+":"), "")
}

// step returns the lines of one step of a job.
func step(t *testing.T, jobName, name string) string {
	t.Helper()
	return block(t, job(t, jobName), "      - name: "+name)
}

// condition returns the if of a job or step, on one line.
func condition(t *testing.T, text, indent string) string {
	t.Helper()
	return strings.Join(strings.Fields(block(t, text, indent+"if: |")), " ")
}

// runStep is tryStep for a script that must succeed.
func runStep(t *testing.T, script string, tools map[string]string, env map[string]string) (calls, out string) {
	t.Helper()
	calls, out, err := tryStep(t, "", script, tools, env)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return calls, out
}

// tryStep runs a step's script in dir as the runner does (bash -e), with
// stand-ins for the named tools that write their arguments to a file, one call a
// line. It returns those lines, the script's output and how it ended.
func tryStep(t *testing.T, dir, script string, tools map[string]string, env map[string]string) (calls, out string, err error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the step runs on Linux")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available")
	}
	if strings.Contains(script, "${{") {
		t.Fatalf("the script has an expression in it, it must read the environment:\n%s", script)
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	for name, body := range tools {
		tool := "#!/bin/sh\necho \"" + name + " $*\" >> \"$CALLS\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(tool), 0o700); err != nil { //nolint:gosec // must be executable
			t.Fatal(err)
		}
	}
	set := map[string]string{"PATH": pathWith(bin), "CALLS": log}
	for k, v := range env {
		set[k] = v
	}
	cmd := exec.Command(bash, "-e", "-c", script)
	cmd.Dir = dir
	cmd.Env = environ(set)
	b, err := cmd.CombinedOutput()
	c, _ := os.ReadFile(log)
	return string(c), string(b), err
}

// fakeVersion is a stand-in program that reports $REPORTED as its version.
const fakeVersion = `echo "DNSieve - DNS Filtering Proxy - $REPORTED (abc1234)"`

// Every build job runs what it built, before the upload, and stops the release
// when the program does not start or reports another version.
func TestReleaseRunsBuiltPrograms(t *testing.T) {
	for _, tc := range []struct{ job, step, program, upload string }{
		{"build-linux", "Run the built programs", "linux/dnsieve_1.2.3.4-linux-amd64", "Linux artifacts"},
		{"build-windows", "Run the built program", "windows/dnsieve_1.2.3.4-windows-amd64.exe", "Windows artifacts"},
		{"build-macos-arm64", "Run the built program", "darwin/dnsieve_1.2.3.4-darwin-arm64", "macOS arm64 artifact"},
		{"build-macos-amd64", "Run the built program", "darwin/dnsieve_1.2.3.4-darwin-amd64", "macOS amd64 artifact"},
	} {
		text := job(t, tc.job)
		if run, upload := strings.Index(text, "- name: "+tc.step+"\n"), strings.Index(text, "- name: Upload "+tc.upload+"\n"); run < 0 || run > upload {
			t.Errorf("%s does not run the program before the upload", tc.job)
		}
		script := block(t, step(t, tc.job, tc.step), "        run: |")
		for _, run := range []struct {
			name, program, packaged string // what each of them does
			reported                string
			ok                      bool
		}{
			{"right version", fakeVersion, fakeVersion, "1.2.3.4", true},
			{"wrong version", fakeVersion, fakeVersion, "1.0.0.0", false},
			{"longer version", fakeVersion, fakeVersion, "1.2.3.45", false},
			{"does not start", "exit 1", fakeVersion, "1.2.3.4", false},
			{"packaged one does not start", fakeVersion, "exit 1", "1.2.3.4", tc.job != "build-linux"},
		} {
			t.Run(tc.job+"/"+run.name, func(t *testing.T) {
				dir := t.TempDir()
				program := filepath.Join(dir, "build", filepath.FromSlash(tc.program))
				if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(program, []byte("#!/bin/sh\n"+run.program+"\n"), 0o700); err != nil { //nolint:gosec // must be executable
					t.Fatal(err)
				}
				unpack := `[ "$1 $2" = "-x build/linux/dnsieve_1.2.3.4-linux-amd64.deb" ] || exit 1
mkdir -p "$3/usr/bin"
printf '#!/bin/sh\n%s\n' "$PACKAGED" > "$3/usr/bin/dnsieve"
chmod +x "$3/usr/bin/dnsieve"`
				_, out, err := tryStep(t, dir, script, map[string]string{"dpkg-deb": unpack},
					map[string]string{"FULL_VERSION": "1.2.3.4", "REPORTED": run.reported, "PACKAGED": run.packaged})
				if (err == nil) != run.ok {
					t.Errorf("ended with %v, want success %v\n%s", err, run.ok, out)
				}
			})
		}
	}
}

// A version that is out already stops the run before anything is built, and so
// does a failed lookup.
func TestReleaseStopsAtExistingTag(t *testing.T) {
	script := block(t, step(t, "resolve-version", "Resolve version and build number"), "        run: |")
	for _, tc := range []struct {
		name, kind, tag, git string
		ok                   bool
	}{
		{"new release", "release", "v1.2.3", "", true},
		{"new beta", "beta", "v1.2.3-beta.4", "", true},
		{"existing release", "release", "v1.2.3", `echo "abc1234 refs/tags/v1.2.3"`, false},
		{"existing beta", "beta", "v1.2.3-beta.4", `echo "abc1234 refs/tags/v1.2.3-beta.4"`, false},
		{"failed lookup", "release", "v1.2.3", "exit 128", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "output")
			calls, out, err := tryStep(t, t.TempDir(), script, map[string]string{"git": tc.git, "curl": ""}, map[string]string{
				"INPUT_VERSION": "1.2.3", "INPUT_BUILD_NUMBER": "4", "INPUT_RELEASE_TYPE": tc.kind,
				"GITHUB_OUTPUT": output, "GITHUB_RUN_ID": "",
			})
			if (err == nil) != tc.ok {
				t.Errorf("ended with %v, want success %v\n%s", err, tc.ok, out)
			}
			if want := "git ls-remote --tags origin refs/tags/" + tc.tag + "\n"; calls != want {
				t.Errorf("ran:\n%swant:\n%s", calls, want)
			}
			b, _ := os.ReadFile(output)
			if got := strings.Contains(string(b), "tag_name="+tc.tag+"\n"); got != tc.ok {
				t.Errorf("tag passed on: %v, want %v\n%s", got, tc.ok, b)
			}
		})
	}
}

// The tag goes on the commit the publish job pushed, not on the default branch.
func TestReleaseTagsTheReleasedCommit(t *testing.T) {
	push := step(t, "publish", "Commit and push version files")
	if !strings.Contains(push, "id: push\n") || !strings.Contains(push, `echo "sha=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"`) {
		t.Errorf("the pushed commit is not passed on:\n%s", push)
	}
	if release := step(t, "publish", "Create GitHub Release"); !strings.Contains(release, "target_commitish: ${{ steps.push.outputs.sha }}\n") {
		t.Errorf("the tag is not put on the pushed commit:\n%s", release)
	}
}

// The docker job runs the image it pushed for every platform it was built for,
// and stops the release when one does not work or DNS is not answered.
func TestReleaseRunsPushedImage(t *testing.T) {
	const image = "ghcr.io/secu-tools/dnsieve:1.2.3.4"
	text := job(t, "docker")
	if strings.Index(text, "- name: Run the pushed image\n") < strings.Index(text, "- name: Build and push\n") {
		t.Error("the image does not run after the push")
	}
	_, platforms, _ := strings.Cut(step(t, "docker", "Build and push"), "platforms: ")
	platforms, _, _ = strings.Cut(platforms, "\n")
	var versions string
	for _, p := range strings.Split(platforms, ",") {
		versions += "docker run --rm --pull always --platform " + p + " " + image + " --version\n"
	}

	script := block(t, step(t, "docker", "Run the pushed image"), "        run: |")
	docker := `case "$1 $*" in
"exec "*) exit "$DNS" ;;
*" --version") case "$*" in *" linux/$BROKEN "*) REPORTED=1.0.0.0 ;; esac; ` + fakeVersion + ` ;;
esac`
	for _, tc := range []struct {
		name, broken, dns string
		ok                bool
	}{
		{"works", "none", "0", true},
		{"wrong version in one image", "riscv64", "0", false},
		{"no DNS answer", "none", "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, out, err := tryStep(t, "", script, map[string]string{"docker": docker, "sleep": ""},
				map[string]string{
					"IMAGE": "ghcr.io/secu-tools/dnsieve", "FULL_VERSION": "1.2.3.4",
					"REPORTED": "1.2.3.4", "BROKEN": tc.broken, "DNS": tc.dns,
				})
			if (err == nil) != tc.ok {
				t.Errorf("ended with %v, want success %v\n%s", err, tc.ok, out)
			}
			if tc.ok && !strings.HasPrefix(calls, versions) {
				t.Errorf("ran:\n%swant first, one for each platform built:\n%s", calls, versions)
			}
		})
	}
}

// The jobs that run before the release is published push the version tag
// only: what users pull by channel must not change if publishing then fails.
func TestReleaseImagesArePushedByVersionOnly(t *testing.T) {
	channel := regexp.MustCompile(`dnsieve:(latest|beta)|(?i)channel`)
	for _, name := range []string{"docker", "docker-windows"} {
		text := job(t, name)
		if m := channel.FindString(text); m != "" {
			t.Errorf("job %s uses a channel tag (%q) before the release exists", name, m)
		}
		if !strings.Contains(text, "ghcr.io/secu-tools/dnsieve:") {
			t.Errorf("job %s pushes no version tag", name)
		}
	}
	if got := block(t, step(t, "docker", "Build and push"), "        with:"); !strings.Contains(got,
		"tags: ghcr.io/secu-tools/dnsieve:${{ needs.resolve-version.outputs.full_version }}\n") {
		t.Errorf("the image is not tagged with the full version alone:\n%s", got)
	}
}

// The channel tags move after a published release, and only then.
func TestReleaseChannelTagsWaitForPublish(t *testing.T) {
	text := job(t, "docker-channel")
	if !strings.Contains(text, "needs: [resolve-version, docker, docker-windows, publish]\n") {
		t.Error("docker-channel does not wait for docker, docker-windows and publish")
	}
	want := "!cancelled() && needs.publish.result == 'success' && " +
		"(needs.docker.result == 'success' || needs.docker-windows.result == 'success')"
	if got := condition(t, text, "    "); got != want {
		t.Errorf("docker-channel runs if %s\nwant %s", got, want)
	}
	if strings.Contains(job(t, "publish"), "docker-channel") {
		t.Error("publish must not wait for docker-channel")
	}
}

func TestReleaseMovesChannelTags(t *testing.T) {
	const (
		image = "ghcr.io/secu-tools/dnsieve"
		move  = "docker buildx imagetools create --prefer-index=false --tag " + image
		win   = "-windows-ltsc2022"
	)
	tests := []struct{ name, pre, linux, windows, want string }{
		{"release", "false", "success", "skipped", move + ":latest " + image + ":1.2.3.4\n"},
		{"beta", "true", "success", "skipped", move + ":beta " + image + ":1.2.3.4\n"},
		{"Windows only", "false", "skipped", "success", move + ":latest" + win + " " + image + ":1.2.3.4" + win + "\n"},
		{"both", "true", "success", "success", move + ":beta " + image + ":1.2.3.4\n" +
			move + ":beta" + win + " " + image + ":1.2.3.4" + win + "\n"},
	}
	script := block(t, step(t, "docker-channel", "Move channel tags"), "        run: |")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls, out := runStep(t, script, map[string]string{"docker": ""}, map[string]string{
				"FULL_VERSION": "1.2.3.4", "IS_PRERELEASE": tt.pre,
				"LINUX_RESULT": tt.linux, "WINDOWS_RESULT": tt.windows,
			})
			if calls != tt.want {
				t.Errorf("ran:\n%swant:\n%s\noutput:\n%s", calls, tt.want, out)
			}
		})
	}
}

// Without a release, the images pushed for it go, whichever job failed. A
// failure to move the channel tags after a release does not remove them.
func TestReleaseCleanupRemovesUnreleasedImages(t *testing.T) {
	const name = "Delete GHCR image versions (no release)"
	want := "needs.publish.result != 'success' && " +
		"(needs.docker.result != 'skipped' || needs.docker-windows.result != 'skipped')"
	text := step(t, "cleanup", name)
	if got := condition(t, text, "        "); got != want {
		t.Errorf("images are removed if %s\nwant %s", got, want)
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not available")
	}

	const versions = `[
  {"id": 11, "metadata": {"container": {"tags": ["latest", "1.2.3.3"]}}},
  {"id": 12, "metadata": {"container": {"tags": []}}},
  {"id": 13, "metadata": {"container": {"tags": ["latest-windows-ltsc2022", "1.2.3.3-windows-ltsc2022"]}}}`
	const (
		linux   = `, {"id": 21, "metadata": {"container": {"tags": ["1.2.3.4"]}}}`
		windows = `, {"id": 22, "metadata": {"container": {"tags": ["1.2.3.4-windows-ltsc2022"]}}}`
	)
	tests := []struct {
		name, versions string
		want           []string
	}{
		{"both pushed", versions + linux + windows + "]", []string{"21", "22"}},
		{"Linux pushed", versions + linux + "]", []string{"21"}},
		{"Windows pushed", versions + windows + "]", []string{"22"}},
		{"nothing pushed", versions + "]", nil},
		{"no package yet", "[]", nil},
	}
	script := block(t, text, "        run: |")
	deleted := regexp.MustCompile(`(?m)^curl .*-X DELETE .*/packages/container/dnsieve/versions/(\S+)$`)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls, out := runStep(t, script,
				map[string]string{"curl": `case "$*" in *DELETE*) ;; *) printf '%s' "$VERSIONS" ;; esac`},
				map[string]string{
					"FULL_VERSION": "1.2.3.4", "GITHUB_REPOSITORY": "secu-tools/dnsieve",
					"GITHUB_TOKEN": "test", "VERSIONS": tt.versions,
				})
			var got []string
			for _, m := range deleted.FindAllStringSubmatch(calls, -1) {
				got = append(got, m[1])
			}
			if strings.Join(got, " ") != strings.Join(tt.want, " ") || strings.Count(calls, "DELETE") != len(tt.want) {
				t.Errorf("deleted %v, want %v\ncalls:\n%soutput:\n%s", got, tt.want, calls, out)
			}
		})
	}
}
