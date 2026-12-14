package com.oldmod.net;
import io.netty.buffer.*; import java.io.*;
public class PacketSync { public Object decode(ByteBuf buf) throws Exception { return new ObjectInputStream(new ByteBufInputStream(buf)).readObject(); } }
