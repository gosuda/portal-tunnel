package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent/service"
)

var (
	errWaitPortalAgentShutdownAgentStill = errors.New("wait for portal agent shutdown: agent is still running")
	errPortalAgentStoppedBeforeDashboard = errors.New("portal agent stopped before dashboard was ready")
)

// RunService executes the Portal agent under the OS service manager.
func RunService(ctx context.Context, cfg Config) error {
	return service.Run(ctx, cfg.Agent.ServiceName, func(ctx context.Context) error {
		return Run(ctx, cfg)
	})
}

// StartService installs and starts the Portal agent OS service and waits until its Control API reports ready.
func StartService(ctx context.Context, configPath string, cfg Config) (AgentStatusResponse, error) {
	resolvedConfigPath, err := filepath.Abs(strings.TrimSpace(configPath))
	if err != nil {
		return AgentStatusResponse{}, err
	}
	executable, err := os.Executable()
	if err != nil {
		return AgentStatusResponse{}, err
	}
	executable, err = filepath.Abs(executable)
	if err != nil {
		return AgentStatusResponse{}, err
	}
	def := service.Definition{
		Name:        strings.TrimSpace(cfg.Agent.ServiceName),
		DisplayName: "Portal Agent",
		Description: "Manages Portal tunnel definitions and relay membership.",
		Executable:  executable,
		Args:        []string{"agent", "run", "--service", "--config", resolvedConfigPath},
		WorkingDir:  filepath.Dir(resolvedConfigPath),
	}
	if err := service.Install(ctx, def); err != nil {
		return AgentStatusResponse{}, fmt.Errorf("install portal agent service: %w; use --foreground when the OS service manager is unavailable", err)
	}
	if err := service.Start(ctx, cfg.Agent.ServiceName); err != nil {
		return AgentStatusResponse{}, fmt.Errorf("start portal agent service: %w; use --foreground when the OS service manager is unavailable", err)
	}
	return WaitStatus(ctx, cfg.Agent.StateDir, nil)
}

// RestartService stops any running Portal agent service, waits for shutdown, and starts it again.
func RestartService(ctx context.Context, configPath string, cfg Config, warn io.Writer) (AgentStatusResponse, error) {
	shutdownErr := Shutdown(ctx, cfg.Agent.StateDir)
	if err := service.Stop(ctx, cfg.Agent.ServiceName); err != nil && warn != nil {
		if shutdownErr != nil {
			fmt.Fprintf(warn, "Warning: existing agent stop failed: %v\n", errors.Join(shutdownErr, err))
		} else {
			fmt.Fprintf(warn, "Warning: service manager stop failed: %v\n", err)
		}
	}
	if err := WaitStopped(ctx, cfg.Agent.StateDir); err != nil {
		return AgentStatusResponse{}, err
	}
	return StartService(ctx, configPath, cfg)
}

// StopService shuts down a running Portal agent and disables its OS service.
// It returns wasRunning=false when the agent was already stopped.
func StopService(ctx context.Context, cfg Config, warn io.Writer) (bool, error) {
	shutdownErr := Shutdown(ctx, cfg.Agent.StateDir)
	serviceErr := service.StopDisable(ctx, cfg.Agent.ServiceName)
	if errors.Is(shutdownErr, ErrNotRunning) {
		if serviceErr != nil && warn != nil {
			fmt.Fprintf(warn, "Warning: agent is not running, but service manager cleanup failed: %v\n", serviceErr)
		}
		return false, nil
	}
	if shutdownErr != nil {
		return true, fmt.Errorf("stop portal agent: %w", errors.Join(shutdownErr, serviceErr))
	}
	if err := WaitStopped(ctx, cfg.Agent.StateDir); err != nil {
		return true, fmt.Errorf("stop portal agent: %w", errors.Join(err, serviceErr))
	}
	if serviceErr != nil && warn != nil {
		fmt.Fprintf(warn, "Warning: agent stopped, but service manager cleanup failed: %v\n", serviceErr)
	}
	return true, nil
}

// ResolveStateDir determines the effective agent state directory from an explicit override or config file.
func ResolveStateDir(configPath, stateDir string) (string, error) {
	if stateDir != "" {
		return stateDir, nil
	}
	_, statErr := os.Stat(configPath)
	if statErr == nil {
		cfg, err := LoadExistingConfig(configPath)
		if err != nil {
			return "", err
		}
		return cfg.Agent.StateDir, nil
	}
	if errors.Is(statErr, os.ErrNotExist) {
		return service.DefaultDataDir(), nil
	}
	return "", statErr
}

// WaitStatus polls the agent Control API in stateDir until it responds, ctx expires, or errCh reports early termination.
func WaitStatus(ctx context.Context, stateDir string, errCh <-chan error) (AgentStatusResponse, error) {
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		select {
		case err := <-errCh:
			if err == nil {
				return AgentStatusResponse{}, errPortalAgentStoppedBeforeDashboard
			}
			return AgentStatusResponse{}, err
		default:
		}

		status, err := Status(ctx, stateDir)
		if err == nil {
			return status, nil
		}
		lastErr = err
		select {
		case err := <-errCh:
			if err == nil {
				return AgentStatusResponse{}, errPortalAgentStoppedBeforeDashboard
			}
			return AgentStatusResponse{}, err
		case <-ctx.Done():
			return AgentStatusResponse{}, fmt.Errorf("wait for portal agent status: %w", lastErr)
		case <-ticker.C:
		}
	}
}

// WaitStopped polls the agent Control API in stateDir until it reports ErrNotRunning.
func WaitStopped(ctx context.Context, stateDir string) error {
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	for {
		_, err := Status(ctx, stateDir)
		if err != nil {
			if errors.Is(err, ErrNotRunning) {
				return nil
			}
			return fmt.Errorf("check portal agent status while waiting for shutdown: %w", err)
		}
		select {
		case <-ctx.Done():
			return errWaitPortalAgentShutdownAgentStill
		case <-ticker.C:
		}
	}
}
