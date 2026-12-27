/**
 * Finds the frontend's calls to bound Go methods and checks them against the
 * generated Wails bindings. Only boundCalls.test.ts uses this module: the
 * helpers in $lib/api/backend take the service and the method as strings, so
 * the type checker cannot see a call to a method that does not exist.
 */
import ts from 'typescript';
import { parse } from 'svelte/compiler';

const HELPERS = new Set(['callBackend', 'callBackendWithError', 'callBackendVoidWithError', 'callBackendVoid']);

/** The number of arguments of each bound method, by "Service.Method". */
export type BoundMethods = Map<string, number>;

/**
 * One use of a call helper. services and methods hold every name the source
 * allows (a constant may choose between two), and are empty when the source
 * does not say. args is null when a spread hides the number of arguments.
 */
export interface BackendCall {
  file: string;
  line: number;
  services: string[];
  methods: string[];
  args: number | null;
}

/** Reads the bound methods from the generated declarations, given as path to source. */
export function boundMethods(declarations: Record<string, string>): BoundMethods {
  const bound: BoundMethods = new Map();
  for (const [path, source] of Object.entries(declarations)) {
    const service = path.slice(path.lastIndexOf('/') + 1).replace(/\.d\.ts$/, '');
    for (const statement of ts.createSourceFile(path, source, ts.ScriptTarget.Latest).statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name) {
        bound.set(`${service}.${statement.name.text}`, statement.parameters.length);
      }
    }
  }
  return bound;
}

/** A node of the tree the Svelte parser returns, for the markup and the scripts alike. */
interface Node {
  type: string;
  start: number;
  [key: string]: unknown;
}

function isNode(value: unknown): value is Node {
  return typeof value === 'object' && value !== null && typeof (value as Node).type === 'string';
}

/** Calls visit for every node below value; a visit that returns false keeps the walk out of that node. */
function walk(value: unknown, visit: (node: Node) => boolean | void): void {
  if (typeof value !== 'object' || value === null) return;
  if (isNode(value) && visit(value) === false) return;
  for (const child of Object.values(value)) walk(child, visit);
}

/** Counts the bindings of each name, and keeps the initial value of each constant. */
function readBindings(tree: unknown): { count: Map<string, number>; constants: Map<string, Node> } {
  const count = new Map<string, number>();
  const constants = new Map<string, Node>();
  const bind = (pattern: unknown): void => walk(pattern, (node) => {
    if (node.type === 'Identifier') count.set(node.name as string, (count.get(node.name as string) ?? 0) + 1);
  });
  walk(tree, (node) => {
    if (node.type === 'VariableDeclaration') {
      for (const { id, init } of node.declarations as { id: Node; init: Node | null }[]) {
        bind(id);
        if (node.kind === 'const' && id.type === 'Identifier' && init) constants.set(id.name as string, init);
      }
    }
    bind(node.params);
    if (node.type === 'EachBlock') bind(node.context);
  });
  return { count, constants };
}

/** Finds every use of a call helper in a .ts or .svelte source. */
export function backendCalls(file: string, source: string): BackendCall[] {
  // The Svelte parser reads both kinds of file, so one search covers them. An
  // end tag inside a module's string would end the script, so it is escaped.
  const text = file.endsWith('.svelte')
    ? source
    : `<script lang="ts">${source.replaceAll('</script', '<\\/script')}\n</script>`;
  const tree = parse(text, { modern: true });
  const { count, constants } = readBindings(tree);
  const calls: BackendCall[] = [];

  /** Returns the strings a node can be, or none when the source does not say. */
  const strings = (node: Node | undefined): string[] => {
    if (node?.type === 'Literal' && typeof node.value === 'string') return [node.value];
    if (node?.type === 'ConditionalExpression') {
      const branches = [strings(node.consequent as Node), strings(node.alternate as Node)];
      return branches.some((branch) => branch.length === 0) ? [] : branches.flat();
    }
    // A name bound twice may be another variable here, so it is not resolved.
    if (node?.type === 'Identifier' && count.get(node.name as string) === 1) {
      return strings(constants.get(node.name as string));
    }
    return [];
  };

  const isHelper = (node: Node): boolean => node.type === 'Identifier' && HELPERS.has(node.name as string);
  const add = (node: Node, args: Node[]): void => {
    calls.push({
      file,
      line: text.slice(0, node.start).split('\n').length,
      services: strings(args[0]),
      methods: strings(args[1]),
      args: args.some((arg) => arg.type === 'SpreadElement') ? null : args.length - 2,
    });
  };

  const visit = (node: Node): boolean | void => {
    if (node.type === 'ImportSpecifier') {
      const imported = node.imported as Node;
      if (isHelper(imported) && imported.name !== (node.local as Node).name) add(node, []);
      return false;
    }
    if (node.type === 'FunctionDeclaration' && isHelper(node.id as Node)) {
      walk(node.body, visit);
      return false;
    }
    if (node.type === 'CallExpression') {
      const callee = node.callee as Node;
      const name = callee.type === 'MemberExpression' && !callee.computed ? (callee.property as Node) : callee;
      if (isHelper(name)) {
        add(node, node.arguments as Node[]);
        walk(node.arguments, visit);
        return false;
      }
    }
    // The helper is renamed or used as a value: the calls made through it
    // cannot be followed, so the use itself is reported.
    if (isHelper(node)) add(node, []);
  };
  walk(tree, visit);
  return calls;
}

/** Reports whether the source names the service and the method of a call. */
export function isNamed(call: BackendCall): boolean {
  return call.services.length > 0 && call.methods.length > 0;
}

/** Says what is wrong with a call; the result is empty when it matches the bound methods. */
export function callProblems(call: BackendCall, bound: BoundMethods): string[] {
  const at = `${call.file}:${call.line}`;
  if (!isNamed(call)) return [`${at}: the source does not name the service and the method, so the call cannot be checked`];
  return call.services.flatMap((service) => call.methods.flatMap((method) => {
    const want = bound.get(`${service}.${method}`);
    if (want === undefined) return [`${at}: ${service}.${method} is not a bound method`];
    if (call.args === null) return [`${at}: ${service}.${method} has a spread argument, so its arguments cannot be counted`];
    if (call.args !== want) return [`${at}: ${service}.${method} takes ${want} argument(s), the call passes ${call.args}`];
    return [];
  }));
}
