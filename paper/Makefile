.PHONY: figures pdf pdflatex clean

figures: generate_figures.py ../docs/benchmarks/summary.json
	uv run --with matplotlib --with numpy python3 generate_figures.py

pdf: main.tex references.bib figures/fig1_attractors.pdf figures/fig2_cryptanalysis.pdf figures/fig4_scaling.pdf
	tectonic -X compile main.tex

pdflatex: main.tex references.bib
	pdflatex -interaction=nonstopmode main.tex
	bibtex main
	pdflatex -interaction=nonstopmode main.tex
	pdflatex -interaction=nonstopmode main.tex

clean:
	rm -f main.aux main.bbl main.blg main.log main.out main.fls main.fdb_latexmk main.synctex.gz main.toc
