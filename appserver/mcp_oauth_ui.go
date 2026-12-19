package appserver

import (
	"html/template"
	"net/http"
	"strings"
)

const defaultOAuthPageCSS = `:root{color-scheme:light dark;--bg:#f8f9fa;--card:#ffffff;--border:#e2e6ea;--text:#182026;--muted:#5c6b77;--accent:#275d45;--accent-hover:#1f4c38;--accent-text:#ffffff;--soft:#e9f2ee;--danger:#b42318;--danger-soft:#fef3f2}
@media (prefers-color-scheme:dark){:root{--bg:#111518;--card:#181d21;--border:#2c353d;--text:#eef2f5;--muted:#98a6b3;--accent:#4c9a76;--accent-hover:#5db089;--accent-text:#0c1712;--soft:#1a2d24;--danger:#f97066;--danger-soft:#2e1717}.card{box-shadow:0 14px 36px rgba(0,0,0,.45)}}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:1.5rem;background:var(--bg);color:var(--text);font-family:Inter,ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased;overflow-wrap:anywhere}
.card{width:min(440px,100%);background:var(--card);border:1px solid var(--border);border-radius:14px;padding:1.75rem;display:flex;flex-direction:column;gap:1rem;box-shadow:0 12px 32px rgba(0,0,0,.08)}
.brand{display:inline-flex;align-items:center;gap:.5rem;font-weight:700;font-size:.9rem;letter-spacing:-.01em;color:var(--accent);line-height:1.2}
.brand svg{display:block;flex-shrink:0}
.badge{width:fit-content;padding:.2rem .6rem;border-radius:999px;font-size:.72rem;font-weight:600;background:var(--soft);color:var(--accent)}
h1{margin:0;font-size:1.25rem;line-height:1.3;letter-spacing:-.02em;color:var(--text)}
.meta,.desc,.foot{margin:0;font-size:.875rem;line-height:1.55;color:var(--muted)}
.desc p{margin:0}
.desc p+p{margin-top:.65rem}
.meta strong,.desc strong,.foot strong{color:var(--text)}
.desc a,.foot a{color:var(--text);font-weight:600;text-decoration:underline;text-underline-offset:2px;text-decoration-color:var(--border)}
.desc a:hover,.foot a:hover{color:var(--accent);text-decoration-color:var(--accent)}
.callback{font-size:.75rem;color:var(--muted);background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:.55rem .75rem;word-break:break-all}
.callback code,.desc code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--text)}
.actions{display:flex;gap:.65rem;flex-wrap:wrap;padding-top:.25rem}
.actions-col{display:flex;flex-direction:column;gap:.65rem;padding-top:.25rem}
.btn{display:inline-flex;align-items:center;justify-content:center;border-radius:8px;padding:.65rem 1rem;font-size:.875rem;font-weight:600;cursor:pointer;border:1px solid transparent;text-decoration:none;font-family:inherit;transition:background-color 140ms ease,border-color 140ms ease;-webkit-tap-highlight-color:transparent;touch-action:manipulation}
.btn:disabled{opacity:.55;cursor:not-allowed}
.btn-primary{background:var(--accent);color:var(--accent-text);flex:1}
.btn-primary:hover:not(:disabled){background:var(--accent-hover);color:var(--accent-text)}
.btn-secondary{background:var(--card);color:var(--text);border-color:var(--border)}
.btn-secondary:hover:not(:disabled){background:var(--bg)}
.foot{font-size:.75rem;border-top:1px solid var(--border);padding-top:.85rem}
.err{margin:0;font-size:.8125rem;color:var(--danger);background:var(--danger-soft);border-radius:8px;padding:.55rem .75rem;white-space:pre-wrap}
.err:empty{display:none}
#connections{margin:0;padding:0;list-style:none;border-top:1px solid var(--border)}
#connections:empty{display:none}
#connections li{padding:.75rem 0;border-bottom:1px solid var(--border);font-size:.875rem;color:var(--text);display:flex;flex-direction:column;gap:.5rem;align-items:flex-start}
button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
@media (max-width:480px){body{padding:1rem}.card{padding:1.25rem}}`

// oauthPageTemplate is the consent page chrome. Product sentences, including
// how to sign in outside hosted mode, come from Text.OAuthConsent and are parsed
// with it: they are trusted static strings from the application. {{.Name}}
// stays client-supplied and is escaped by html/template.
const oauthPageTemplate = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{if .Connections}}{{.Title}} — {{.Product}}{{else}}Authorize {{.Name}} — {{.Product}}{{end}}</title>
<style>{{if .PageCSS}}{{.PageCSS}}{{else}}` + defaultOAuthPageCSS + `{{end}}</style>
<script src="/oauth/app.js" defer></script></head><body data-connections="{{.Connections}}"{{if .SignInPath}} data-signin="{{.SignInPath}}"{{end}}><main class="card"{{if not .Connections}} data-client="{{.Name}}"{{end}}>{{if .BrandHTML}}{{.BrandHTML}}{{else}}<div class="brand">{{if .BrandIconSVG}}{{.BrandIconSVG}}{{end}}<span>{{.Product}}</span></div>{{end}}{{if .Connections}}<div class="badge">MCP Connections</div><h1>{{.Title}}</h1><div class="desc">@@CONNECTIONS@@</div><ul id="connections"></ul><p id="message" class="err" role="status"></p><div class="actions"><button type="button" id="reload" class="btn btn-secondary">Refresh connections</button></div><p class="desc">{{if .Hosted}}To sign in, <a href="/" target="_blank" rel="noopener">open the reader</a> and choose Log in with email, then return here.{{else}}@@SIGNIN@@{{end}}</p><p class="foot"><a href="{{.ManageHref}}">{{.ManageLabel}}</a></p>{{else}}<div id="badge" class="badge">MCP Authorization</div><h1 id="heading">Allow {{.Name}} to access {{.Product}}?</h1><p id="meta" class="meta" hidden>Signed in as <strong id="meta-email"></strong></p><div id="consent-desc" class="desc">@@REQUEST@@</div><p id="signin-desc" class="desc" hidden>Sign in to <strong>{{.Product}}</strong> first. Once signed in, you’ll return straight here to approve or deny access.</p><div id="callback" class="callback">Callback: <code>{{.Redirect}}</code></div><p id="message" class="err" role="status"></p><div id="actions" class="actions"><button type="button" id="approve" class="btn btn-primary">Allow access</button><button type="button" id="deny" class="btn btn-secondary">Deny</button></div>{{if .SignInPath}}<div id="signin-actions" class="actions-col" hidden><a id="signin" class="btn btn-primary">Sign in to {{.Product}}</a></div>{{else}}<p class="desc">{{if .Hosted}}To sign in, <a href="/" target="_blank" rel="noopener">open the reader</a> and choose Log in with email, then return here.{{else}}@@SIGNIN@@{{end}}</p>{{end}}<p class="foot">You can disconnect this assistant anytime from <a href="{{.ManageHref}}">{{.ManageLabel}}</a> inside {{.Product}}.</p>{{end}}</main></body></html>`

func newOAuthTemplate(consent OAuthConsentText) (*template.Template, error) {
	source := strings.Replace(oauthPageTemplate, "@@CONNECTIONS@@", consent.ConnectionsHTML, 1)
	source = strings.Replace(source, "@@REQUEST@@", consent.RequestHTML, 1)
	source = strings.Replace(source, "@@SIGNIN@@", consent.SignInHTML, 1)
	return template.New("oauth").Parse(source)
}

func (o *mcpOAuth) oauthPage(w http.ResponseWriter, title, name, redirect string, connections bool, hosted ...bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page := o.rt.cfg.Text.OAuthConsent.Page
	signIn, manage, manageLabel := page.SignInPath, page.ConnectionsPath, page.ConnectionsLabel
	if connections {
		// Only the consent request has a return target the application accepts.
		signIn = ""
	}
	if manage == "" {
		manage = "/oauth/connections"
	}
	if manageLabel == "" {
		manageLabel = "Connected apps"
	}
	_ = o.rt.oauthTemplate.Execute(w, struct {
		Title, Name, Redirect, Product   string
		Connections                      bool
		Hosted                           bool
		PageCSS                          template.CSS
		BrandHTML                        template.HTML
		BrandIconSVG                     template.HTML
		SignInPath, ManageHref           string
		ManageLabel                      string
	}{title, name, redirect, o.rt.cfg.Identity.DisplayName, connections, len(hosted) > 0 && hosted[0], template.CSS(page.CSS), template.HTML(page.BrandHTML), template.HTML(page.BrandIconSVG), signIn, manage, manageLabel})
}

func oauthScript(storageKey string) string {
	return `"use strict";
const message=document.getElementById("message");
const signIn=document.body.dataset.signin||"";
function auth(){try{const raw=JSON.parse(localStorage.getItem(` + jsString(storageKey) + `)||"{}");const rec=raw.record||raw.model||{};return{token:typeof raw.token==="string"?raw.token:"",email:typeof rec.email==="string"?rec.email:""}}catch{return{token:"",email:""}}}
function token(){return auth().token}
async function request(path,body){
 const t=token();if(!t)throw Object.assign(Error("Sign in to the reader in this browser first, then return here."),{code:"login_required"});
 const response=await fetch(path,{method:body===undefined?"GET":"POST",credentials:"omit",headers:{Authorization:"Bearer "+t,Accept:"application/json","Content-Type":"application/json"},body:body===undefined?undefined:JSON.stringify(body),redirect:"error"});
 const result=await response.json();if(!response.ok)throw Object.assign(Error(result.error_description||"Request failed. Please sign in again."),{code:result.error});return result;
}
function showSignIn(note){
 const link=document.getElementById("signin");if(link){link.href=signIn+"?next="+encodeURIComponent(location.pathname+location.search)}
 const badge=document.getElementById("badge");if(badge)badge.textContent="Sign in required";
 const card=document.querySelector("main.card");
 const heading=document.getElementById("heading");if(heading&&card&&card.dataset.client)heading.textContent="Sign in to authorize "+card.dataset.client;
 for(const id of["meta","consent-desc","callback","actions"]){const el=document.getElementById(id);if(el)el.hidden=true}
 for(const id of["signin-desc","signin-actions"]){const el=document.getElementById(id);if(el)el.hidden=false}
 message.textContent=note;
}
async function consent(approve){
 const buttons=document.querySelectorAll("button");buttons.forEach(b=>b.disabled=true);message.textContent="";
 try{const result=await request("/oauth/authorize"+location.search,{approve});location.assign(result.redirect)}catch(e){if(signIn&&e.code==="login_required"){showSignIn("Your sign-in has expired. Log in to continue.");return}message.textContent=e.message;buttons.forEach(b=>b.disabled=false)}
}
async function connections(){
 const list=document.getElementById("connections");list.replaceChildren();message.textContent="";
 try{const result=await request("/oauth/connections");for(const item of result.connections){const li=document.createElement("li"),label=document.createElement("span"),button=document.createElement("button");label.textContent=item.name+" — connected "+new Date(item.created*1000).toLocaleDateString();button.type="button";button.className="btn btn-secondary";button.textContent="Revoke access";button.onclick=async()=>{button.disabled=true;try{await request("/oauth/connections",{id:item.id});await connections();message.textContent="Access revoked."}catch(e){message.textContent=e.message;button.disabled=false}};li.append(label,button);list.append(li)}if(!result.connections.length)message.textContent="No connected apps."}catch(e){message.textContent=e.message}
}
if(document.body.dataset.connections==="true"){document.getElementById("reload").onclick=connections;connections()}else{document.getElementById("approve").onclick=()=>consent(true);document.getElementById("deny").onclick=()=>consent(false);const session=auth();if(signIn&&!session.token){showSignIn("")}else if(session.email){const meta=document.getElementById("meta"),email=document.getElementById("meta-email");if(meta&&email){email.textContent=session.email;meta.hidden=false}}}
`
}
