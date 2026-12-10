/* Small same-origin UI; catalog/media use the opaque cookie, never a JWT/password in JavaScript. */
package ssc.auth.browser

object BrowserPage {
    fun render(view: BrowserView): String = """
        <!doctype html><html lang="pt"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>SSC — streaming autenticado</title>
        <style nonce="${view.csrf}">
          body{font:17px system-ui;max-width:900px;margin:40px auto;padding:0 24px;line-height:1.6;color:#17233b}
          code{overflow-wrap:anywhere;background:#edf2fa;padding:12px;display:block}
          button,select{padding:10px 14px;margin:4px 8px 4px 0}button{cursor:pointer}
          video{display:block;width:100%;margin-top:16px;background:#111;border-radius:8px}.note{color:#58647a}
        </style></head><body>
        <h1>Streaming autenticado SSC</h1>
        <p id="status">${if (view.authenticated) "Autenticado: ${view.userId}" else "À espera da autenticação no cliente local."}</p>
        <section id="pairing" ${if (view.authenticated) "hidden" else ""}>
          <p>Executa o cliente local com <strong>--browser</strong> e introduz este código quando pedido:</p>
          <code id="pairing-code">${view.pairingCode ?: ""}</code>
          <p class="note">Código temporário, utilizável uma vez. A password e a chave privada ficam no cliente local.</p>
        </section>
        <form id="logout" method="post" action="/session/logout" ${if (!view.authenticated) "hidden" else ""}>
          <input id="csrf" type="hidden" name="csrf" value="${view.csrf}"><button type="submit">Terminar sessão</button>
        </form>
        <section id="player" ${if (!view.authenticated) "hidden" else ""}>
          <label for="catalog">Vídeo</label><select id="catalog"></select>
          <button id="refresh" type="button">Atualizar catálogo</button>
          <button id="play" type="button">Reproduzir</button>
          <p id="media-status" class="note"></p>
          <video id="video" controls preload="metadata" playsinline></video>
        </section>
        <script nonce="${view.csrf}">
        let catalogLoaded=false;
        const video=document.getElementById('video');
        async function catalog(){
          const response=await fetch('/catalog',{cache:'no-store'});
          if(!response.ok)throw new Error('Catálogo indisponível (HTTP '+response.status+').');
          const names=(await response.text()).split('\n').filter(Boolean);
          const select=document.getElementById('catalog');
          select.replaceChildren();
          for(const name of names){const option=document.createElement('option');option.value=name;option.textContent=decodeURIComponent(name);select.appendChild(option);}
          document.getElementById('media-status').textContent=names.length?'Seleciona um vídeo.':'Não há vídeos disponíveis.';
          catalogLoaded=true;
        }
        document.getElementById('refresh').addEventListener('click',()=>catalog().catch(showError));
        document.getElementById('play').addEventListener('click',()=>{
          const name=document.getElementById('catalog').value;
          if(!name)return;
          video.src='/video/'+name;
          video.play().catch(()=>showError(new Error('Não foi possível reproduzir. Verifica a sessão e a ligação.')));
        });
        video.addEventListener('error',()=>showError(new Error('Vídeo interrompido ou indisponível. Verifica a sessão e a ligação.')));
        function showError(error){document.getElementById('media-status').textContent=error.message;}
        async function poll(){
          try{
            const response=await fetch('/session/status',{cache:'no-store'});
            if(response.status===401){
              document.getElementById('status').textContent='Sessão ou código expirou. Atualiza a página para autenticar novamente.';
              document.getElementById('play').disabled=true;
              document.getElementById('refresh').disabled=true;
              return;
            }
            if(!response.ok)throw new Error('status');
            const state=await response.json();
            document.getElementById('status').textContent=state.authenticated?'Autenticado: '+state.userId+' · expira '+new Date(state.expiresAt*1000).toLocaleTimeString():'À espera da autenticação no cliente local.';
            document.getElementById('pairing').hidden=state.authenticated;
            document.getElementById('logout').hidden=!state.authenticated;
            document.getElementById('player').hidden=!state.authenticated;
            document.getElementById('csrf').value=state.csrf;
            if(state.authenticated&&!catalogLoaded)await catalog().catch(showError);
            setTimeout(poll,1500);
          }catch(error){document.getElementById('status').textContent='Ligação ao proxy interrompida. Atualiza a página para tentar novamente.';}
        }
        setTimeout(poll,500);
        </script></body></html>
    """.trimIndent()
}
