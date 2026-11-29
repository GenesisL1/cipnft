# CIPNFT whitepaper (pdflatex via latexmk)
#   make          build CIPNFT_on_GenesisL1_Whitepaper.pdf here
#   make publish  copy it to the repository root (the file cipnft.com links to)
#   make clean    remove build files
DOC := CIPNFT_on_GenesisL1_Whitepaper

# Fixed build date (29 Nov 2026 UTC) so that rebuilds are byte-identical.
export SOURCE_DATE_EPOCH ?= 1795910400
export FORCE_SOURCE_DATE := 1

all: $(DOC).pdf

$(DOC).pdf: $(DOC).tex
	latexmk -pdf -interaction=nonstopmode -halt-on-error $(DOC).tex

publish: $(DOC).pdf
	cp $(DOC).pdf ../$(DOC).pdf

clean:
	latexmk -C $(DOC).tex

.PHONY: all publish clean
