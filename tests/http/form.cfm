<cfsetting showdebugoutput="false">
<cfscript>
	// HTTP-level check of the `form` matcher: a real post through the engine's own form parser.
	// Answers with what a rule in shadow would have logged, and with field and body still intact for the application.
	sink  = new tests.specs.support.CaptureSink();
	guard = new cfRequestGuard.RequestGuard( { secret: "x", sinks: [], rules: [
		{ name: "early", action: "deny", when: { path: "form\.cfm", query: "early" } },
		{ name: "f", action: "deny", mode: "shadow", when: { form: "union\++select" } }
	] } );
	guard.addSink( sink );
	snap     = guard.snapshot();
	decision = guard.inspect( snap );
	cfcontent( type = "application/json" );
	writeOutput( serializeJSON( {
		"action": decision.action,
		"detail": arrayLen( sink.all() ) ? sink.all()[ 1 ].detail : "",
		"parsed": structKeyExists( snap, "formFields" ),
		"comment": form.comment ?: "",
		"body": toString( getHttpRequestData().content )
	} ) );
</cfscript>
