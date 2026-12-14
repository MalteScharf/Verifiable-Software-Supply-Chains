# Laufzeitmessung beider Ausbaustufen (Evaluation)

##@ Laufzeitmessung
.PHONY: measure

measure:              ## Laufzeitmessung (Messreihe: RUNS=20, Aufwärmläufe: WARMUP=1, nur eine Stufe: VARIANT=baseline|hardened)
	python3 Measure/measure.py $(if $(VARIANT),--variant $(VARIANT)) $(if $(RUNS),--runs $(RUNS)) $(if $(WARMUP),--warmup $(WARMUP))
