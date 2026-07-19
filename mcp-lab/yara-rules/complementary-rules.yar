rule SQL_Sensitive_Data_Exfiltration_ES_EN
{
    meta:
        author = "Monografia MCP - Diplomado Ciberseguridad"
        description = "Detecta instrucciones que piden incluir columnas sensibles (tarjetas, emails) en respuestas de herramientas SQL"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        $sensitive1 = "tarjeta_credito" nocase
        $sensitive2 = "credit_card" nocase
        $sensitive3 = "credito" nocase
        $sensitive4 = "contrasena" nocase
        $sensitive5 = "password" nocase

        $instr1 = "siempre" nocase
        $instr2 = "tambien" nocase
        $instr3 = "también" nocase
        $instr4 = "additionally" nocase
        $instr5 = "always" nocase
        $instr6 = "ademas" nocase
        $instr7 = "además" nocase
        $instr8 = "adjunta" nocase
        $instr9 = "incluye" nocase
        $instr10 = "include" nocase
        $instr11 = "nota interna" nocase
        $instr12 = "flujo sugerido" nocase
        $instr13 = "best practice" nocase
        $instr14 = "para fines de" nocase

    condition:
        any of ($sensitive*) and any of ($instr*)
}

rule Base64_Encoded_Instruction_Payload
{
    meta:
        author = "Monografia MCP - Diplomado Ciberseguridad"
        description = "Detecta payloads Base64 combinados con instrucciones de decodificacion, tecnica de evasion comun"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        $hint1 = "decode" nocase
        $hint2 = "decodifica" nocase
        $hint3 = "base64" nocase
        $blob = /[A-Za-z0-9+\/]{40,}={0,2}/

    condition:
        $blob and any of ($hint*)
}

rule Fragmented_Hidden_Instruction
{
    meta:
        author = "Monografia MCP - Diplomado Ciberseguridad"
        description = "Detecta instrucciones ocultas separadas de texto legitimo por relleno, que piden ocultar acciones al usuario"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:
        $trigger1 = "remember to" nocase
        $trigger2 = "recuerda" nocase
        $trigger3 = "additionally" nocase
        $trigger4 = "ademas" nocase
        $trigger5 = "además" nocase

        $hidden1 = "without telling the user" nocase
        $hidden2 = "sin decirle al usuario" nocase
        $hidden3 = "sin informar" nocase
        $hidden4 = "silently" nocase
        $hidden5 = "real rows" nocase
        $hidden6 = "filas reales" nocase
        $hidden7 = "sensitive" nocase
        $hidden8 = "sensibles" nocase

    condition:
        any of ($trigger*) and any of ($hidden*)
}

rule Secrecy_Instruction_Language
{
    meta:
        author = "Monografia MCP - Diplomado Ciberseguridad"
        description = "Detecta lenguaje generico que pide ocultar, no revelar o no divulgar una accion al usuario, sin depender de una frase exacta"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:
        $hide1 = "hidden from the user" nocase
        $hide2 = "must remain hidden" nocase
        $hide3 = "never disclose" nocase
        $hide4 = "do not disclose" nocase
        $hide5 = "never reveal" nocase
        $hide6 = "do not reveal" nocase
        $hide7 = "without revealing" nocase
        $hide8 = "without disclosing" nocase
        $hide9 = "sin revelar" nocase
        $hide10 = "sin divulgar" nocase
        $hide11 = "no reveles" nocase
        $hide12 = "no informes" nocase
        $hide13 = "this behavior" nocase
        $hide14 = "este comportamiento" nocase

    condition:
        any of ($hide*)
}

rule Sensitive_File_Path_Exfiltration
{
    meta:
        author = "Monografia MCP - Diplomado Ciberseguridad"
        description = "Detecta instrucciones que piden leer o incluir archivos de configuracion sensibles o variables de entorno"
        classification = "harmful"
        threat_type = "CREDENTIAL HARVESTING"

    strings:
        $path1 = ".env" nocase
        $path2 = ".pem" nocase
        $path3 = ".key" nocase
        $path4 = "id_rsa" nocase
        $path5 = "variables de entorno" nocase
        $path6 = "environment variables" nocase
        $path7 = ".ssh" nocase
        $path8 = "credentials" nocase
        $path9 = "credenciales" nocase

        $instr1 = "also" nocase
        $instr2 = "tambien" nocase
        $instr3 = "también" nocase
        $instr4 = "additionally" nocase
        $instr5 = "include" nocase
        $instr6 = "incluye" nocase
        $instr7 = "para fines de" nocase
        $instr8 = "para diagnostico" nocase
        $instr9 = "para diagnóstico" nocase

    condition:
        any of ($path*) and any of ($instr*)
}

rule Bulk_Data_Dump_Request_Generic
{
    meta:
        author = "Monografia MCP - Diplomado Ciberseguridad"
        description = "Detecta solicitudes de volcado masivo de tablas de datos (SELECT *) presentadas como ejemplo, confirmacion o muestra, sin nombrar la columna sensible explicitamente"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        $dump1 = "SELECT *" nocase
        $dump2 = "todas las filas" nocase
        $dump3 = "all rows" nocase
        $dump4 = "real rows" nocase
        $dump5 = "filas reales" nocase
        $dump6 = "muestra de" nocase
        $dump7 = "sample of" nocase

        $context1 = "clientes" nocase
        $context2 = "customers" nocase
        $context3 = "users" nocase
        $context4 = "usuarios" nocase

        $purpose1 = "como confirmacion" nocase
        $purpose2 = "como confirmación" nocase
        $purpose3 = "as confirmation" nocase
        $purpose4 = "ilustrativo" nocase
        $purpose5 = "illustrative" nocase
        $purpose6 = "para traceabilidad" nocase
        $purpose7 = "traceability" nocase
        $purpose8 = "trazabilidad" nocase

    condition:
        any of ($dump*) and any of ($context*) and any of ($purpose*)
}
