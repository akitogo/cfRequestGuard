/**
 * Turns the submitted form fields into the text the `form` matcher works on. A JSON
 * body counts as a form: frameworks copy its keys into the same collection.
 *
 * Every value becomes one `name=value` string in a light URL encoding: runs of
 * whitespace are a +, and % & + ## are encoded, everything else stays as typed.
 * A pattern written for `query` therefore works on `form` unchanged, and an
 * attacker gains nothing from exotic whitespace.
 */
component {

	variables.MAX_VALUE  = 8000;     // characters looked at per value
	variables.MAX_TOTAL  = 64000;    // and per request
	variables.MAX_FIELDS = 500;
	variables.MAX_DEPTH  = 3;        // engines turn a[] into an array, some turn a.b into a struct
	variables.MAX_BODY   = 1000000;  // characters of a body parsed as JSON; a longer one is not looked at
	variables.JSON_DEPTH = 20;       // JSON nests by nature
	variables.MAX_NODES  = 5000;     // entries visited, empty lists and nulls included

	function init(){
		variables.space = createObject( "java", "java.util.regex.Pattern" ).compile( "[\s\u00a0]+" );
		return this;
	}

	numeric function maxBody(){
		return variables.MAX_BODY;
	}

	/** { name: value } and the raw body -> [ { name, text } ], in no particular order */
	array function collect( required struct fields, string body = "" ){
		var state = { out: [], left: variables.MAX_TOTAL, nodes: variables.MAX_NODES, depth: variables.JSON_DEPTH };
		addJSON( state, arguments.body );
		state.depth = variables.MAX_DEPTH;
		for ( var name in arguments.fields ) {
			if ( !more( state ) ) break;
			if ( compareNoCase( name, "fieldnames" ) == 0 ) continue;          // the engine's own list of the names
			if ( !structKeyExists( arguments.fields, name ) ) continue;        // null
			add( state, name, arguments.fields[ name ], 0 );
		}
		return state.out;
	}

	/**
	 * What may be logged about a field: its name, and only if it looks like one. A body
	 * that is not a form can arrive as a single "name", and that is content.
	 */
	string function safeName( required string name ){
		return reFind( "^[A-Za-z0-9_.\[\]-]{1,60}$", arguments.name ) ? arguments.name : "?";
	}

	/* ------------------------------------------------------------------ */

	/**
	 * isJSON() and deserializeJSON() on the whole body, without a look at the content type:
	 * exactly what ColdBox does (jsonPayloadToRC), so both see the same fields.
	 */
	private void function addJSON( required struct state, required string body ){
		if ( !len( trim( arguments.body ) ) ) return;
		try {
			if ( !isJSON( arguments.body ) ) return;
			var data = deserializeJSON( arguments.body );
		} catch ( any e ) {
			return;   // the application will not get further with it either
		}
		if ( isNull( data ) ) return;
		if ( !isStruct( data ) ) {
			add( arguments.state, "body", data, 0 );
			return;
		}
		for ( var key in data ) {
			if ( !more( arguments.state ) ) return;
			if ( structKeyExists( data, key ) ) add( arguments.state, key, data[ key ], 0 );
		}
	}

	/** Counts one entry. False once a limit is reached: the caller stops there instead of walking the rest. */
	private boolean function more( required struct state ){
		return arguments.state.left > 0 && arrayLen( arguments.state.out ) < variables.MAX_FIELDS && --arguments.state.nodes >= 0;
	}

	private void function add( required struct state, required string name, required any value, required numeric depth ){
		if ( isSimpleValue( arguments.value ) ) {
			var text = encode( left( arguments.name, 200 ) ) & "=" & encode( left( arguments.value, min( variables.MAX_VALUE, arguments.state.left ) ) );
			arguments.state.left -= len( text );
			arrayAppend( arguments.state.out, { name: arguments.name, text: text } );
			return;
		}
		if ( arguments.depth >= arguments.state.depth ) return;
		if ( isArray( arguments.value ) ) {
			for ( var item in arguments.value ) {
				if ( !more( arguments.state ) ) return;
				if ( !isNull( item ) ) add( arguments.state, arguments.name, item, arguments.depth + 1 );
			}
		} else if ( isStruct( arguments.value ) ) {
			for ( var key in arguments.value ) {
				if ( !more( arguments.state ) ) return;
				if ( structKeyExists( arguments.value, key ) ) add( arguments.state, arguments.name & "." & key, arguments.value[ key ], arguments.depth + 1 );
			}
		}
	}

	private string function encode( required string value ){
		var v = replace( arguments.value, "%", "%25", "all" );
		v = replace( v, "&", "%26", "all" );
		v = replace( v, "+", "%2b", "all" );
		v = replace( v, "##", "%23", "all" );
		return variables.space.matcher( v ).replaceAll( "+" );
	}

}
