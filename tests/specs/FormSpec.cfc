/** The `form` matcher: what it sees, what it reports and what it never reports. */
component extends="testbox.system.BaseSpec" {

	function beforeAll(){
		var cfg = new cfRequestGuard.models.Config().read( expandPath( "/cfRequestGuard/config/requestguard.example.json.cfm" ) );
		variables.formRule = {};
		variables.urlRule  = {};
		for ( var r in cfg.rules ) {
			if ( r.name == "exploit-probe-form" ) variables.formRule = r;
			if ( r.name == "exploit-probe" ) variables.urlRule = r;
		}
		variables.enforced = duplicate( variables.formRule );
		structDelete( variables.enforced, "mode" );
		variables.guard = guardWith( [ variables.enforced ] );
	}

	private any function guardWith( required array rules, any sink = "" ){
		var g = new cfRequestGuard.RequestGuard( { mode: "enforce", secret: "test-secret", sinks: [], rules: arguments.rules,
			strikes: { threshold: 1, windowSeconds: 60, banSeconds: 60 } } );
		if ( isObject( arguments.sink ) ) g.addSink( arguments.sink );
		return g;
	}

	private struct function post( required struct fields ){
		return {
			method: "POST", path: "/contact", query: "", host: "www.example.test", remoteAddr: "198.51.100.7", clientIP: "198.51.100.7",
			headers: { "user-agent": "Mozilla/5.0", "content-type": "application/x-www-form-urlencoded" }, cookies: {}, ua: "Mozilla/5.0", referer: "", now: now(),
			form: arguments.fields
		};
	}

	/** Every value that did not get the expected verdict; empty = all as expected. */
	private array function unexpected( required array values, required string expected ){
		var out = [];
		for ( var v in arguments.values ) {
			if ( variables.guard.inspect( post( { "q": v } ) ).action != arguments.expected ) arrayAppend( out, v );
		}
		return out;
	}

	private struct function send( required struct args ){
		var attrs = { url: "http://#cgi.server_name#:#cgi.server_port#/tests/http/form.cfm#arguments.args.query ?: ''#", method: "post", result: "local.res", timeout: 20 };
		if ( arguments.args.multipart ?: false ) attrs.multipart = true;
		cfhttp( attributeCollection = attrs ) {
			if ( structKeyExists( arguments.args, "json" ) ) {
				cfhttpparam( type = "header", name = "Content-Type", value = "application/json" );
				cfhttpparam( type = "body", value = arguments.args.json );
			} else {
				for ( var f in arguments.args.fields ) cfhttpparam( type = "formfield", name = f[ 1 ], value = f[ 2 ] );
			}
		}
		return deserializeJSON( local.res.fileContent );
	}

	function run(){
		describe( "form matcher, example rule", function(){
			it( "ships in shadow, never bans, and carries every SQL pattern of exploit-probe", function(){
				expect( formRule.mode ?: "" ).toBe( "shadow" );
				expect( formRule.strike ).toBeFalse();
				var urlPatterns = [];
				for ( var g in urlRule.when.any ) if ( structKeyExists( g, "query" ) && !find( "jndi", g.query ) ) arrayAppend( urlPatterns, g.query );
				var formPatterns = [];
				for ( var g in formRule.when.any ) arrayAppend( formPatterns, g.form );
				expect( arrayLen( urlPatterns ) ).toBe( 5 );
				for ( var p in urlPatterns ) expect( arrayFind( formPatterns, p ) ).toBeGT( 0 );
			} );
			it( "finds injections as a form sends them, decoded", function(){
				expect( unexpected( [
					"1' OR '1'='1", "1 AND 1=1", "5 or 7=7", "(5) and (3=3", "1 UNION SELECT NULL,NULL--", "1/**/union/**/all/**/select/**/1,2",
					"1' ORDER BY 5--", "1' ORDER BY 5 ##", "admin' or not 'a'='a", "x') or name like 'a", "sleep(5)", "1;WAITFOR DELAY '0:0:5'",
					"1; select * from information_schema.tables", "1'" & chr( 9 ) & "or" & chr( 13 ) & chr( 10 ) & "'1'='1", "1'" & repeatString( " ", 60 ) & "or 1=1", "1'" & chr( 160 ) & "or 1=1"
				], "deny" ) ).toBe( [] );
			} );
			it( "finds a statement appended after a semicolon", function(){
				expect( unexpected( [
					"1; delete from orders where id > 0 --", "1;DROP TABLE users", "1;/**/update/**/users/**/set/**/admin=1", "1; insert into log values(1)", "x; select version()",
					"1; select * from users", "1;exec xp_dirtree", "1; truncate orders", "1; alter table users add x int", "1; copy t to program 'id'", "1;declare @x int"
				], "deny" ) ).toBe( [] );
			} );
			it( "leaves ordinary input alone", function(){
				expect( unexpected( [
					"", "black and white", "Union Jack", "please select a union member", "western union, select service", "2 and 3", "rock 'n' roll", "O'Brien or Smith",
					"100% cotton & 50% wool + more", "Hello," & chr( 10 ) & "I'd like 2 or 3 prints. Is 40 x 60 = ok?" & chr( 10 ) & "Thanks!", "order by mail", "Thanks; call me tomorrow", "Two prints; delete the third one from my order, please", "Please update my address; set delivery to Friday",
					"First open the list; select the blue one", "margin:0; color:red; update", "she said ""yes"" and left", "me+news@example.test"
				], "allow" ) ).toBe( [] );
			} );
			it( "stays fast on long repetitive input", function(){
				var slow = [];
				for ( var token in [ "/**/", "/*", " ", "1 or ", "' or ", "union/**/", "union select ", ";", "; ", ";/**/", "; delete ", "; copy a", "; update a ", "1/*a*/and/*b*/", "(", "'", "%", "&" ] ) {
					var started = getTickCount();
					variables.guard.inspect( post( { "a": "1" & repeatString( token, int( 8000 / len( token ) ) ), "b": repeatString( token, int( 60000 / len( token ) ) ) } ) );
					if ( getTickCount() - started > 2000 ) arrayAppend( slow, token );
				}
				expect( slow ).toBe( [] );
			} );
		} );

		describe( "form matcher, reporting", function(){
			it( "names the field and never the value", function(){
				var sink = new support.CaptureSink();
				var shadowed = duplicate( enforced );
				shadowed.mode = "shadow";
				var g = guardWith( [ shadowed ], sink );
				expect( g.inspect( post( { "email": "a@example.test", "password": "s3cret' or '1'='1" } ) ).action ).toBe( "allow" );
				expect( arrayLen( sink.all() ) ).toBe( 1 );
				expect( sink.all()[ 1 ].detail ).toBe( "field=password" );
				expect( serializeJSON( sink.all()[ 1 ] ) ).notToInclude( "s3cret" );
			} );
			it( "does not repeat a field name that is really content", function(){
				var sink = new support.CaptureSink();
				var g = guardWith( [ enforced ], sink );
				var odd = {};
				odd[ '{"password":"s3cret","q":"1 union select null"}' ] = "";
				g.inspect( post( odd ) );
				expect( sink.all()[ 1 ].detail ).toBe( "field=?" );
			} );
			it( "looks into lists and nested fields", function(){
				var sink = new support.CaptureSink();
				var g = guardWith( [ enforced ], sink );
				g.inspect( post( { "order[]": [ "12", "13 and 1=1" ] } ) );
				g.inspect( post( { "filter": { "name": "x' or 1=1" } } ) );
				expect( sink.all()[ 1 ].detail ).toBe( "field=order[]" );
				expect( lCase( sink.all()[ 2 ].detail ) ).toBe( "field=filter.name" );
			} );
			it( "reports a field only when its own group matched", function(){
				var sink = new support.CaptureSink();
				var g = guardWith( [ { name: "a", action: "log", when: { any: [ { form: "x", path: "/nowhere" }, { ua: "Mozilla" } ] } }, { name: "b", action: "log", when: { ua: "Mozilla" } } ], sink );
				g.inspect( post( { "q": "x" } ) );
				expect( sink.all()[ 1 ].detail ).toBe( "" );
				expect( sink.all()[ 2 ].detail ).toBe( "" );
			} );
			it( "ignores the form of a request that cannot have one", function(){
				var s = post( { "q": "1 and 1=1" } );
				structDelete( s, "form" );
				expect( variables.guard.inspect( s ).action ).toBe( "allow" );
			} );
		} );

		describe( "form matcher over HTTP", function(){
			it( "sees urlencoded, multipart and list fields, and leaves them to the application", function(){
				var evil = "1 union  select null";
				var r = send( { fields: [ [ "comment", evil ] ] } );
				expect( r.action ).toBe( "allow" );
				expect( r.detail ).toBe( "field=comment" );
				expect( r.comment ).toBe( evil );
				expect( send( { fields: [ [ "comment", evil ] ], multipart: true } ).detail ).toBe( "field=comment" );
				expect( send( { fields: [ [ "ids[]", "1" ], [ "ids[]", evil ] ] } ).detail ).toMatch( "^field=ids(\[\])?$" );   // Lucee drops the brackets
				expect( send( { fields: [ [ "comment", "a friendly note" ] ] } ).detail ).toBe( "" );
			} );
			it( "does not parse the form of a request that an earlier rule stopped, nor a JSON body", function(){
				var early = send( { fields: [ [ "comment", "1 union select null" ] ], query: "?early" } );
				expect( early.action ).toBe( "deny" );
				expect( early.parsed ).toBeFalse();
				expect( send( { json: '{"comment":"1 union select null"}' } ).detail ).toBe( "" );
			} );
		} );
	}

}
