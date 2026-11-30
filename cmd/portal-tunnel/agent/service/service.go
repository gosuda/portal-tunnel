package service

const defaultConfigFilename = "config.toml"

type Definition struct {
	Name        string
	DisplayName string
	Description string
	Executable  string
	Args        []string
	WorkingDir  string
}
