# Rewriting fixtures

Golden tests for `internal/rewrite`. Each file in `rewrite/` is an input
(synthetic pages modelled on publisher and DSpace responses), and the
matching `.golden` file is the expected output after rewriting. `.html` files
go through the HTML rewriter; others through the text rewriter.

After changing the rewriter, regenerate and review the diff:

    go test ./internal/rewrite -update
    git diff testing/fixtures
