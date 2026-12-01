# LOBO Antivírus 3.0
Scanner manual de APKs acessíveis via SHA-256. Base experimental de três hashes não validados. Não substitui Play Protect. Não requer root. Firewall, proteção contínua e atualização automática não implementados.

Revisão 32: ícone e escudo internos, barra de progresso. Motor preservado.
Push na main compila release sem assinatura e executa testes unitários. Para obter APK, configure o segredo privado LOBO_SIGNING_BUNDLE em Settings > Secrets and variables > Actions e execute Compilar LOBO Android 3.0 via Run workflow. O workflow verifica o certificado fixo antes de disponibilizar o APK. Não faça commit da chave nem da senha. Mantenha backup seguro. A primeira instalação da versão assinada com o novo certificado exige remover as versões anteriores assinadas com debug; futuras versões devem manter o certificado permanente. Não confunda compilação com validação em aparelho.
