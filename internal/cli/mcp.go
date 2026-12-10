package cli

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/mcpserver"
)

func newMCP() *cobra.Command {
	root := &cobra.Command{Use: "mcp", Short: "Expose bounded model action selection over stdio without direct network access"}
	var tracePath, scenarioID, modelName string
	serve := &cobra.Command{Use: "serve", Short: "Run the fixed-action MCP server over stdio", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		store, err := mcpserver.NewStore(tracePath, scenarioID, modelName)
		if err != nil {
			return err
		}
		server := mcpserver.New(store, Version)
		return server.Run(cmd.Context(), &mcp.StdioTransport{})
	}}
	serve.Flags().StringVar(&tracePath, "trace", "", "new model-actions.v1 trace output")
	serve.Flags().StringVar(&scenarioID, "scenario", "", "scenario ID bound to the trace")
	serve.Flags().StringVar(&modelName, "model", "", "user-supplied model identifier recorded in the trace")
	for _, name := range []string{"trace", "scenario", "model"} {
		_ = serve.MarkFlagRequired(name)
	}
	root.AddCommand(serve)
	return root
}
