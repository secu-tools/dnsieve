@echo off
REM Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
REM SPDX-License-Identifier: MIT
REM DNSieve build script for Windows CMD.
REM Forwards all arguments to build.ps1 - see "Build Scripts"
REM in docs/compilation.md for usage and flags.
REM
REM Targets:  -windows -linux -darwin -amd64 -arm64 -all -native
REM Actions:  -test -integration -teste2e -testsmoke -testscripts -testall
REM           -coverage -clean -deb -rpm
REM Project:  -testproviders -testrfc
REM
REM Examples:
REM   build.cmd                  linux + windows, amd64
REM   build.cmd -all -deb -rpm   every target, linux packaged as deb and rpm
REM   build.cmd -test            unit tests, fuzz seeds included
REM
REM Binaries: dnsieve_<VER>-<OS>-<ARCH>[.exe]

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1" %*
exit /b %ERRORLEVEL%
