// A small interpreter for the n8n nodes these workflows use. It runs the exported JSON,
// connections included, with fake HTTP responses. It does not replace a test in n8n.
import { readFileSync } from 'node:fs';

export const load = (name) => JSON.parse(readFileSync(new URL(`../workflows/${name}.json`, import.meta.url)));
const items = (list) => list.map((i) => ({ json: i.json }));

export class Engine {
  // http(request) returns the response body. forms: answers given to each Wait node, in order.
  constructor({ workflows, http, config = {}, forms = [] }) {
    Object.assign(this, { workflows, http, config, forms: [...forms] });
    this.staticData = {};
    this.requests = [];
    this.emails = [];
  }

  run(name, start, input) {
    const wf = this.workflows[name];
    const nodes = Object.fromEntries(wf.nodes.map((n) => [n.name, n]));
    const done = {};
    const loops = {};
    const node$ = (n) => ({ isExecuted: n in done, first: () => done[n][0], all: () => done[n] });
    const queue = [[start, input]];
    let last = [];
    while (queue.length) {
      const [current, incoming] = queue.shift();
      const outputs = this.exec(name, nodes[current], incoming, node$, loops);
      const chosen = outputs.findIndex((o) => o && o.length);
      done[current] = chosen >= 0 ? outputs[chosen] : [];
      last = done[current];
      const branches = wf.connections[current]?.main || [];
      outputs.forEach((o, i) => { if (o && o.length) for (const t of branches[i] || []) queue.push([t.node, o]); });
    }
    return { last, done };
  }

  exec(wfName, node, input, node$, loops) {
    const p = node.parameters;
    const scope = { $: node$, $json: input[0]?.json };
    const ev = (v) => {
      if (typeof v !== 'string' || !v.startsWith('=')) return v;
      const js = (code) => new Function(...Object.keys(scope), `return (${code})`)(...Object.values(scope));
      const whole = v.match(/^=\{\{((?:(?!\}\}).)*)\}\}$/s);
      return whole ? js(whole[1]) : v.slice(1).replace(/\{\{(.*?)\}\}/gs, (_, c) => js(c));
    };
    const pairs = (g) => Object.fromEntries((g?.parameters || []).map((x) => [x.name, ev(x.value)]));

    switch (node.type.replace('n8n-nodes-base.', '')) {
      case 'webhook': case 'scheduleTrigger': case 'executeWorkflowTrigger': case 'errorTrigger': case 'noOp':
        return [input];
      case 'code': {
        const $input = { first: () => input[0], all: () => input };
        const $getWorkflowStaticData = () => (this.staticData[wfName] ??= {});
        const $execution = { resumeFormUrl: 'https://n8n.example.com/form-waiting/1' };
        const result = new Function('$input', '$', '$getWorkflowStaticData', '$execution', p.jsCode)($input, node$, $getWorkflowStaticData, $execution);
        if (node.name === 'Configuration') Object.assign(result[0].json.config, this.config);
        return [items(result)];
      }
      case 'if': {
        const yes = !!ev(p.conditions.conditions[0].leftValue);
        return yes ? [input, []] : [[], input];
      }
      case 'splitInBatches': {
        const s = (loops[node.name] ??= { todo: [...input], done: [] });
        if (s.started) s.done.push(...input);
        s.started = true;
        return s.todo.length ? [[], [s.todo.shift()]] : [s.done, []];
      }
      case 'executeWorkflow':
        return [this.run('actions', 'Called by workflow', input).last];
      case 'httpRequest': {
        const request = { node: node.name, method: p.method, url: ev(p.url), query: pairs(p.queryParameters), headers: pairs(p.headerParameters),
          body: p.sendBody ? JSON.parse(ev(p.jsonBody)) : undefined };
        this.requests.push(request);
        return [[{ json: this.http(request) }]];
      }
      case 'emailSend':
        this.emails.push({ from: ev(p.fromEmail), to: ev(p.toEmail), subject: ev(p.subject), html: ev(p.html) });
        return [input];
      case 'wait': {
        const answer = this.forms.shift();
        if (answer === undefined) return [[]]; // still waiting
        return [[{ json: typeof answer === 'function' ? answer(this) : answer }]];
      }
      default:
        throw new Error(`node type not supported by the test engine: ${node.type}`);
    }
  }
}
