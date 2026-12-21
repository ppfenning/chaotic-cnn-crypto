.PHONY: pdf pdflatex clean

pdf: main.tex references.bib
	tectonic -X compile main.tex

pdflatex: main.tex references.bib
	pdflatex -interaction=nonstopmode main.tex
	bibtex main
	pdflatex -interaction=nonstopmode main.tex
	pdflatex -interaction=nonstopmode main.tex

clean:
	rm -f main.aux main.bbl main.blg main.log main.out main.fls main.fdb_latexmk main.synctex.gz main.toc
