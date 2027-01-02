package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/internal/cli"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent/dashboard"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent/service"
)

func runAgentCommand(args []string) error {
	return cli.RunCommands(args, os.Stdout, os.Stderr, printAgentUsage, map[string]cli.CommandFunc{
		"run":       runAgentRunCommand,
		"dashboard": runAgentDashboardCommand,
		"stop":      runAgentStopCommand,
		"restart":   runAgentRestartCommand,
		"help": cli.MakeHelpCommand(printAgentUsage, []cli.HelpTopic{
			{Name: "run", Usage: printAgentRunUsage},
			{Name: "dashboard", Usage: printAgentDashboardUsage},
			{Name: "stop", Usage: printAgentStopUsage},
			{Name: "restart", Usage: printAgentRestartUsage},
		}),
	})
}

func registerAgentRunFlags(fs *flag.FlagSet, env *cli.Env, configPath, theme *string, serviceMode, foreground *bool) {
	fs.StringVar(configPath, "config", service.DefaultConfigPath(), "Portal agent TOML config path")
	fs.BoolVar(serviceMode, "service", false, "Run the foreground service process")
	fs.BoolVar(foreground, "foreground", false, "Run in the current process without installing the OS service")
	env.String(fs, theme, "theme", dashboard.DefaultDashboardTheme, "Dashboard color theme with --foreground: amber or green", "PORTAL_TUI_THEME")
}

func registerAgentDashboardFlags(fs *flag.FlagSet, env *cli.Env, configPath, stateDir, theme *string) {
	fs.StringVar(configPath, "config", service.DefaultConfigPath(), "Portal agent TOML config path")
	fs.StringVar(stateDir, "state-dir", "", "Portal agent state directory")
	env.String(fs, theme, "theme", dashboard.DefaultDashboardTheme, "Dashboard color theme: amber or green", "PORTAL_TUI_THEME")
}

func registerAgentStopFlags(fs *flag.FlagSet, configPath, stateDir *string) {
	fs.StringVar(configPath, "config", "", "Portal agent TOML config path")
	fs.StringVar(stateDir, "state-dir", "", "Portal agent state directory")
}

func runAgentRunCommand(args []string) error {
	env := cli.NewEnv(os.Environ())
	var configPath, theme string
	var serviceMode, foreground bool
	fs := cli.NewFlagSet("agent run", printAgentRunUsage)
	registerAgentRunFlags(fs, env, &configPath, &theme, &serviceMode, &foreground)
	if err := cli.ParseFlagSet(fs, args, printAgentRunUsage); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := env.Err(); err != nil {
		return err
	}
	if err := cli.RequireNoArgs(fs.Args(), "agent run"); err != nil {
		printAgentRunUsage(os.Stderr)
		return err
	}
	interactive := foreground && !serviceMode && agentCLIInteractive()
	if interactive {
		if err := validateDashboardTheme(fs, theme); err != nil {
			return err
		}
	}
	cfg, err := agent.LoadExistingConfig(configPath)
	if err != nil {
		return err
	}
	if serviceMode {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
		defer stop()
		return agent.RunService(ctx, cfg)
	}
	if foreground {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
		defer stop()
		if !interactive {
			return agent.Run(ctx, cfg)
		}
		if err := dashboard.RunForeground(ctx, configPath, cfg, theme); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, "Portal agent stopped.")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	status, err := agent.StartService(ctx, configPath, cfg)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "Portal agent running at %s with %d tunnel(s).\n", status.ControlAddr, len(status.Tunnels))
	return nil
}

func runAgentRestartCommand(args []string) error {
	var configPath string
	fs := cli.NewFlagSet("agent restart", printAgentRestartUsage)
	fs.StringVar(&configPath, "config", service.DefaultConfigPath(), "Portal agent TOML config path")
	if err := cli.ParseFlagSet(fs, args, printAgentRestartUsage); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := cli.RequireNoArgs(fs.Args(), "agent restart"); err != nil {
		printAgentRestartUsage(os.Stderr)
		return err
	}
	configPath = cmp.Or(strings.TrimSpace(configPath), service.DefaultConfigPath())
	cfg, err := agent.LoadExistingConfig(configPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	status, err := agent.RestartService(ctx, configPath, cfg, os.Stderr)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "Portal agent restarted at %s with %d tunnel(s).\n", status.ControlAddr, len(status.Tunnels))
	return nil
}

func runAgentStopCommand(args []string) error {
	var configPath, stateDir string
	fs := cli.NewFlagSet("agent stop", printAgentStopUsage)
	registerAgentStopFlags(fs, &configPath, &stateDir)
	if err := cli.ParseFlagSet(fs, args, printAgentStopUsage); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := cli.RequireNoArgs(fs.Args(), "agent stop"); err != nil {
		printAgentStopUsage(os.Stderr)
		return err
	}
	configPath, stateDir = strings.TrimSpace(configPath), strings.TrimSpace(stateDir)
	cfg := agent.Config{Agent: agent.AgentConfig{ServiceName: agent.DefaultServiceName}}
	if configPath != "" || stateDir == "" {
		var err error
		if cfg, err = agent.LoadExistingConfig(cmp.Or(configPath, service.DefaultConfigPath())); err != nil {
			return err
		}
	}
	if stateDir != "" {
		cfg.Agent.StateDir = stateDir
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	wasRunning, err := agent.StopService(ctx, cfg, os.Stderr)
	if err != nil {
		return err
	}
	if !wasRunning {
		fmt.Fprintln(os.Stdout, "Portal agent is not running.")
		return nil
	}
	fmt.Fprintln(os.Stdout, "Portal agent stopped.")
	return nil
}

func runAgentDashboardCommand(args []string) error {
	env := cli.NewEnv(os.Environ())
	var configPath, stateDir, theme string
	fs := cli.NewFlagSet("agent dashboard", printAgentDashboardUsage)
	registerAgentDashboardFlags(fs, env, &configPath, &stateDir, &theme)
	if err := cli.ParseFlagSet(fs, args, printAgentDashboardUsage); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := env.Err(); err != nil {
		return err
	}
	if err := cli.RequireNoArgs(fs.Args(), "agent dashboard"); err != nil {
		printAgentDashboardUsage(os.Stderr)
		return err
	}
	if err := validateDashboardTheme(fs, theme); err != nil {
		return err
	}
	configPath = cmp.Or(strings.TrimSpace(configPath), service.DefaultConfigPath())
	resolvedStateDir, err := agent.ResolveStateDir(configPath, strings.TrimSpace(stateDir))
	if err != nil {
		return err
	}
	return dashboard.RunDashboard(configPath, resolvedStateDir, theme, false)
}

func validateDashboardTheme(fs *flag.FlagSet, theme string) error {
	err := dashboard.ValidateDashboardTheme(theme)
	if err == nil {
		return nil
	}
	source := "PORTAL_TUI_THEME"
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "theme" {
			source = "--theme"
		}
	})
	return fmt.Errorf("invalid dashboard theme from %s: %w", source, err)
}

func agentCLIInteractive() bool {
	stdin, err := os.Stdin.Stat()
	if err != nil || stdin.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	stdout, err := os.Stdout.Stat()
	return err == nil && stdout.Mode()&os.ModeCharDevice != 0
}

func printAgentUsage(w io.Writer) {
	cli.WriteCommandUsage(w,
		[]string{"portal agent run [flags]", "portal agent dashboard [flags]", "portal agent stop [flags]", "portal agent restart [flags]"},
		[]string{"portal agent run", "portal agent run --config config.toml --foreground", "portal agent dashboard", "portal agent stop", "portal agent restart"},
	)
}

func printAgentRunUsage(w io.Writer) {
	cli.WriteCommandUsage(w,
		[]string{"portal agent run [flags]"},
		[]string{"portal agent run", "portal agent run --config config.toml --foreground", "portal agent run --foreground --theme green"},
	)
	fs := cli.NewFlagSet("agent run", nil)
	var configPath, theme string
	var serviceMode, foreground bool
	registerAgentRunFlags(fs, cli.NewEnv(nil), &configPath, &theme, &serviceMode, &foreground)
	cli.WriteFlagDefaults(w, fs)
}

func printAgentDashboardUsage(w io.Writer) {
	cli.WriteCommandUsage(w,
		[]string{"portal agent dashboard [flags]"},
		[]string{"portal agent dashboard", "portal agent dashboard --config config.toml", "portal agent dashboard --theme green"},
	)
	fs := cli.NewFlagSet("agent dashboard", nil)
	var configPath, stateDir, theme string
	registerAgentDashboardFlags(fs, cli.NewEnv(nil), &configPath, &stateDir, &theme)
	cli.WriteFlagDefaults(w, fs)
}

func printAgentStopUsage(w io.Writer) {
	cli.WriteCommandUsage(w,
		[]string{"portal agent stop [flags]"},
		[]string{"portal agent stop", "portal agent stop --config config.toml"},
	)
	fs := cli.NewFlagSet("agent stop", nil)
	var configPath, stateDir string
	registerAgentStopFlags(fs, &configPath, &stateDir)
	cli.WriteFlagDefaults(w, fs)
}

func printAgentRestartUsage(w io.Writer) {
	cli.WriteCommandUsage(w,
		[]string{"portal agent restart [flags]"},
		[]string{"portal agent restart", "portal agent restart --config config.toml"},
	)
	fs := cli.NewFlagSet("agent restart", nil)
	var configPath string
	fs.StringVar(&configPath, "config", service.DefaultConfigPath(), "Portal agent TOML config path")
	cli.WriteFlagDefaults(w, fs)
}
