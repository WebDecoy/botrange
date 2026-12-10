package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/humancorpus"
)

func newCorpus() *cobra.Command {
	root := &cobra.Command{Use: "corpus", Short: "Validate and separately report consented human-operated corpus data"}
	root.AddCommand(newCorpusValidate(), newCorpusReport())
	return root
}

func newCorpusValidate() *cobra.Command {
	return &cobra.Command{Use: "validate <human-corpus.json>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		corpus, err := humancorpus.Read(args[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "corpus=valid\nsessions=%d\nconsent_human_review=asserted_not_independently_verified\n", len(corpus.Sessions))
		return err
	}}
}

func newCorpusReport() *cobra.Command {
	var output string
	cmd := &cobra.Command{Use: "report <human-corpus.json>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		corpus, err := humancorpus.Read(args[0])
		if err != nil {
			return err
		}
		report := humancorpus.Summarize(corpus, time.Now())
		if err := humancorpus.Write(output, report); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "report=%s\nsessions=%d\nseparate_from_automated_baseline=true\n", output, report.Sessions)
		return err
	}}
	cmd.Flags().StringVar(&output, "output", "", "human-baseline-report.v1 output")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}
