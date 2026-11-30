setup.x64:
    load "bin/sleepmask_setup.x64.o"
        merge

    redirect "setupHooks" "setupHooksMask"

hooks.x64:
    load "bin/sleepmask.x64.o"
        merge

    load "bin/sleepmask_hooks.x64.o"
        merge

    generate $KEY 128
    patch "xorkey" $KEY
    
    exportfunc "setupMemory" "__tag_setupMemory"

    addhook "KERNEL32$CreateProcessA"
    attach  "KERNEL32$CreateProcessA" "_CreateProcessA_Mask"

    addhook "KERNEL32$ExitThread"
    attach  "KERNEL32$ExitThread" "_ExitThread_Mask"
    
    addhook "KERNEL32$HeapAlloc"
    attach  "KERNEL32$HeapAlloc" "_HeapAlloc_Mask"
    
    addhook "KERNEL32$HeapFree"
    attach  "KERNEL32$HeapFree" "_HeapFree_Mask"
    
    addhook "KERNEL32$HeapReAlloc"
    attach  "KERNEL32$HeapReAlloc" "_HeapReAlloc_Mask"
    
    addhook "KERNEL32$Sleep"
    attach  "KERNEL32$Sleep" "_Sleep_Mask"

    addhook "WININET$InternetConnectA"
    attach "WININET$InternetConnectA" "_InternetConnectA_Mask"

    addhook "WININET$InternetOpenA"
    attach "WININET$InternetOpenA" "_InternetOpenA_Mask"
