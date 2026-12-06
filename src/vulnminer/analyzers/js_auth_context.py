"""Vincula las claves de un módulo con su uso real en rutas JWT."""

from collections import Counter, defaultdict


def walk(node):
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def _fields(node, *names):
    return (node.child_by_field_name(name) for name in names)


def _jwt_import(node):
    if node.type == "import_statement":
        source = node.child_by_field_name("source")
        clause = next((child for child in node.named_children if child.type == "import_clause"), None)
        if source and source.text[1:-1] == b"jsonwebtoken" and clause:
            for item in clause.named_children:
                if item.type == "identifier":
                    yield item.text
                elif item.type == "namespace_import":
                    yield item.named_children[-1].text
    elif node.type == "lexical_declaration":
        for declaration in node.named_children:
            if declaration.type != "variable_declarator":
                continue
            name, value = _fields(declaration, "name", "value")
            if name.type != "identifier" or value is None or value.type != "call_expression":
                continue
            callee, arguments = _fields(value, "function", "arguments")
            if callee.text == b"require" and len(arguments.named_children) == 1:
                source = arguments.named_children[0]
                if source.type == "string" and source.text[1:-1] == b"jsonwebtoken":
                    yield name.text


def _module_index(root):
    declarations = {}
    handlers = {}
    imports = set()
    for top in root.named_children:
        statement = top.child_by_field_name("declaration") if top.type == "export_statement" else top
        if statement is None:
            continue
        imports.update(_jwt_import(statement))
        if statement.type == "function_declaration":
            handlers[statement.child_by_field_name("name").text] = statement
        if statement.type in {"lexical_declaration", "variable_declaration"}:
            for node in statement.named_children:
                if node.type != "variable_declarator":
                    continue
                name, value = _fields(node, "name", "value")
                if name.type != "identifier" or value is None:
                    continue
                declarations[name.text] = node
                if value.type in {"arrow_function", "function_expression"}:
                    handlers[name.text] = value
    return declarations, handlers, imports


def _shadowed_names(root):
    counts = Counter()
    for node in walk(root):
        if node.type == "import_statement":
            counts.update(_jwt_import(node))
        elif node.type in {"variable_declarator", "function_declaration", "class_declaration"}:
            name = node.child_by_field_name("name")
            if name is not None:
                counts.update(child.text for child in walk(name)
                              if child.type in {"identifier", "shorthand_property_identifier_pattern"})
        elif node.type in {"formal_parameters", "catch_clause", "arrow_function", "assignment_expression"}:
            # El parámetro sin paréntesis y las asignaciones invalidan el
            # vínculo incluso si el nombre parece coincidir con el del módulo.
            field = {"catch_clause": "parameter", "arrow_function": "parameter",
                     "assignment_expression": "left"}.get(node.type)
            target = node.child_by_field_name(field) if field else node
            if target is not None:
                counts.update(child.text for child in walk(target)
                              if child.type in {"identifier", "shorthand_property_identifier_pattern"})
    return {name for name, count in counts.items() if count > 1}


def _calls(handler):
    body = handler.child_by_field_name("body")
    pending = [body] if body is not None else []
    while pending:
        node = pending.pop()
        if node.type in {"arrow_function", "function_expression", "function_declaration", "class_declaration"}:
            continue
        if node.type == "call_expression":
            yield node
        pending.extend(node.named_children)


def _auth_keys(call, jwt_names):
    callee, arguments = _fields(call, "function", "arguments")
    if callee.type != "member_expression" or len(arguments.named_children) < 2:
        return
    owner, method = _fields(callee, "object", "property")
    key = arguments.named_children[1]
    if (owner.type == "identifier" and owner.text in jwt_names and method.text in {b"sign", b"verify"}
            and key.type == "identifier"):
        yield key.text


def _route_uses(route, handlers, jwt_names):
    arguments = route.child_by_field_name("arguments")
    pending = [handlers.get(arg.text) if arg.type == "identifier" else arg for arg in arguments.named_children]
    pending = [node for node in pending if node and node.type in {"arrow_function", "function_expression",
                                                                 "function_declaration"}]
    visited = set()
    while pending:
        handler = pending.pop()
        if handler in visited:
            continue
        visited.add(handler)
        for call in _calls(handler):
            for key in _auth_keys(call, jwt_names):
                yield key, handler
            callee = call.child_by_field_name("function")
            if callee.type == "identifier" and callee.text in handlers:
                pending.append(handlers[callee.text])


def authentication_links(root, routes):
    if not routes:
        return {}
    declarations, handlers, jwt_names = _module_index(root)
    excluded = _shadowed_names(root)
    jwt_names -= excluded
    handlers = {name: node for name, node in handlers.items() if name not in excluded}
    links = defaultdict(set)
    for route in routes:
        for key, handler in _route_uses(route, handlers, jwt_names):
            if key not in declarations or key in excluded:
                continue
            number = route.start_point.row + 1
            links[declarations[key].start_point.row + 1].add(number)
            links[handler.start_point.row + 1].add(number)
    return {line: tuple(sorted(numbers)) for line, numbers in links.items()}
