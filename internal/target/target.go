package target

type Kind string

const (
	KindWeb Kind = "web"
	KindELF Kind = "elf"
	KindPE  Kind = "pe"
)

type Target struct {
	Kind   Kind
	Name   string // stable, user-chosen
	Path   string // binary: local file
	Origin string // web: scheme://host:port
}
