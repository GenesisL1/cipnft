# CIPNFT papers (pdflatex via latexmk)
#   make          build CIPNFT_on_GenesisL1_Whitepaper.pdf and cipnft-pqc-paper.pdf here
#   make publish  copy them to the repository root (the files cipnft.com links to)
#   make clean    remove build files
DOCS := CIPNFT_on_GenesisL1_Whitepaper cipnft-pqc-paper
PDFS := $(addsuffix .pdf,$(DOCS))

# Fixed build date (1 Dec 2026 UTC) so that rebuilds are byte-identical.
export SOURCE_DATE_EPOCH ?= 1796083200
export FORCE_SOURCE_DATE := 1

all: $(PDFS)

%.pdf: %.tex
	latexmk -pdf -interaction=nonstopmode -halt-on-error $<

publish: $(PDFS)
	cp $(PDFS) ../

clean:
	latexmk -C $(addsuffix .tex,$(DOCS))

.PHONY: all publish clean
